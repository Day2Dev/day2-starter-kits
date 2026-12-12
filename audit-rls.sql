-- ============================================================================
-- Day2Dev — Day-2 Vibe Coding: Supabase RLS Audit & Hardening Kit (Ep 01)
-- Paste Step 1 into the Supabase SQL Editor to find every exposed table.
-- ============================================================================

-- 1. AUDIT: List all public tables where Row-Level Security is OFF
SELECT
  schemaname,
  tablename,
  rowsecurity AS rls_enabled
FROM pg_tables
WHERE schemaname = 'public'
  AND rowsecurity = false
ORDER BY tablename;

-- 2. AUDIT: List all tables that have RLS ON, along with their policy count
--    (0 policies = default deny; verify this is intentional for server-only tables)
SELECT
  t.tablename,
  t.rowsecurity AS rls_enabled,
  COUNT(p.policyname) AS policy_count
FROM pg_tables t
LEFT JOIN pg_policies p
  ON p.schemaname = t.schemaname
 AND p.tablename  = t.tablename
WHERE t.schemaname = 'public'
GROUP BY t.tablename, t.rowsecurity
ORDER BY t.rowsecurity ASC, policy_count ASC, t.tablename;

-- 3. AUDIT: Spot overly permissive "allow all" policies AI agents often generate
SELECT
  tablename,
  policyname,
  cmd,
  roles,
  qual AS using_expr,
  with_check
FROM pg_policies
WHERE schemaname = 'public'
  AND (
    trim(coalesce(qual, '')) IN ('true', '(true)')
    OR trim(coalesce(with_check, '')) IN ('true', '(true)')
  )
ORDER BY tablename, policyname;

-- ============================================================================
-- 4. PRODUCTION TEMPLATE: Owner-Scoped Table Policies (with cached auth.uid())
-- Replace `public.projects` and `user_id` with your own table/column names.
-- ============================================================================
/*
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Read own projects"
  ON public.projects FOR SELECT TO authenticated
  USING ((SELECT auth.uid()) = user_id);

CREATE POLICY "Insert own projects"
  ON public.projects FOR INSERT TO authenticated
  WITH CHECK ((SELECT auth.uid()) = user_id);

CREATE POLICY "Update own projects"
  ON public.projects FOR UPDATE TO authenticated
  USING ((SELECT auth.uid()) = user_id)
  WITH CHECK ((SELECT auth.uid()) = user_id);

CREATE POLICY "Delete own projects"
  ON public.projects FOR DELETE TO authenticated
  USING ((SELECT auth.uid()) = user_id);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_projects_user_id
  ON public.projects (user_id);
*/
