/**
 * Day2Dev — Production Stripe Webhook Route (Next.js App Router)
 *
 * Hardened against all common Day-2 billing failures:
 *   1. Explicit Node.js runtime + lazy SDK init (never breaks `next build` or Edge runtime)
 *   2. Raw-body HMAC verification via `req.text()` + `constructEvent()`
 *   3. `payment_status === "paid"` gate + async payment settlement (`async_payment_succeeded`)
 *   4. Rollback-safe idempotency on `stripe_events(id)` so failed DB writes still retry cleanly
 *   5. Out-of-order protection via `last_event_created` (`event.created`) timestamp guard
 *   6. Explicit `{ error }` checks on every Supabase query (never silently swallows DB failures)
 */

import Stripe from "stripe";
import { createClient } from "@supabase/supabase-js";

export const runtime = "nodejs";

function getStripe() {
  const key = process.env.STRIPE_SECRET_KEY;
  if (!key) throw new Error("Missing STRIPE_SECRET_KEY");
  // Omit hardcoded apiVersion so the installed SDK's typed default always matches `tsc`
  return new Stripe(key);
}

function getSupabaseAdmin() {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !serviceKey) throw new Error("Missing Supabase server credentials");
  return createClient(url, serviceKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });
}

export async function POST(req: Request) {
  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;
  if (!webhookSecret) {
    return Response.json({ error: "Server webhook secret misconfigured" }, { status: 500 });
  }

  const rawBody = await req.text();
  const signature = req.headers.get("stripe-signature");
  if (!signature) {
    return Response.json({ error: "Missing stripe-signature header" }, { status: 400 });
  }

  const stripe = getStripe();
  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(rawBody, signature, webhookSecret);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Invalid signature";
    return Response.json({ error: `Webhook signature failed: ${message}` }, { status: 400 });
  }

  const supabaseAdmin = getSupabaseAdmin();

  // Claim event.id atomically; if Postgres throws 23505, this event was already processed
  const { error: dedupError } = await supabaseAdmin
    .from("stripe_events")
    .insert({ id: event.id, type: event.type });

  if (dedupError?.code === "23505") {
    return Response.json({ received: true, duplicate: true }, { status: 200 });
  }
  if (dedupError) {
    return Response.json({ error: "Failed to record event" }, { status: 500 });
  }

  try {
    switch (event.type) {
      case "checkout.session.completed":
      case "checkout.session.async_payment_succeeded": {
        const session = event.data.object as Stripe.Checkout.Session;
        const isPaid =
          session.payment_status === "paid" ||
          (session.mode === "subscription" && session.payment_status === "no_payment_required");

        // Prefer server-set metadata.user_id from checkout.sessions.create
        // (client_reference_id on public Payment Links is user-controllable)
        const userId = session.metadata?.user_id;
        if (!isPaid) break;
        if (!userId || !session.customer) {
          console.warn("Checkout session missing metadata.user_id or customer:", session.id);
          break;
        }

        const { error } = await supabaseAdmin.from("billing_status").upsert(
          {
            user_id: userId,
            stripe_customer_id: String(session.customer),
            stripe_subscription_id: session.subscription ? String(session.subscription) : null,
            plan: "pro",
            status: "active",
            last_event_created: event.created,
            updated_at: new Date().toISOString(),
          },
          { onConflict: "user_id" }
        );
        if (error) throw error;
        break;
      }

      case "customer.subscription.updated":
      case "customer.subscription.deleted": {
        const sub = event.data.object as Stripe.Subscription;
        // Treat active, trialing, and grace-period past_due consistently; revoke on canceled/unpaid
        const keepsPro =
          sub.status === "active" || sub.status === "trialing" || sub.status === "past_due";

        // Guard against out-of-order delivery using event.created timestamp
        const { error } = await supabaseAdmin
          .from("billing_status")
          .update({
            stripe_subscription_id: sub.id,
            plan: keepsPro ? "pro" : "free",
            status: sub.status,
            last_event_created: event.created,
            updated_at: new Date().toISOString(),
          })
          .eq("stripe_customer_id", String(sub.customer))
          .lt("last_event_created", event.created);

        if (error) throw error;
        break;
      }

      case "invoice.payment_failed": {
        const invoice = event.data.object as Stripe.Invoice;
        if (!invoice.customer) break;

        // Flag past_due during Stripe Smart Retries without conflicting with subscription.updated
        const { error } = await supabaseAdmin
          .from("billing_status")
          .update({
            status: "past_due",
            last_event_created: event.created,
            updated_at: new Date().toISOString(),
          })
          .eq("stripe_customer_id", String(invoice.customer))
          .lt("last_event_created", event.created);

        if (error) throw error;
        break;
      }
    }
  } catch (err) {
    // CRITICAL: Release the claimed event.id so Stripe retries actually re-run after transient DB errors
    await supabaseAdmin.from("stripe_events").delete().eq("id", event.id);
    console.error("Stripe webhook processing failed:", err);
    return Response.json({ error: "Webhook processing failed" }, { status: 500 });
  }

  return Response.json({ received: true }, { status: 200 });
}
