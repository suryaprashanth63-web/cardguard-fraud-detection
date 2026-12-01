-- Run this SQL in your Supabase project's SQL Editor to create the tables
-- required by CardGuard Fraud Operations & Cybersecurity Console.

create table if not exists public.transactions (
  id bigint generated always as identity primary key,
  reference_id text not null unique,
  created_at timestamptz not null default now(),
  merchant text not null default 'Manual Screening',
  channel text not null default 'Online',
  card_last4 text not null default '0000',
  ip_address text not null default '127.0.0.1',
  country text not null default 'US',
  billing_country text not null default 'US',
  is_vpn_or_tor boolean not null default false,
  is_new_device boolean not null default false,
  failed_attempts_1h integer not null default 0,
  time_sec double precision not null default 0,
  amount double precision not null default 0,
  ml_probability double precision not null default 0,
  cyber_risk_score double precision not null default 0,
  probability double precision not null,
  risk_level text not null check (risk_level in ('low', 'medium', 'high')),
  decision text not null check (decision in ('Approve', 'Manual Review', 'Block')),
  is_fraud boolean not null default false,
  review_status text not null default 'pending' check (review_status in ('pending', 'confirmed_fraud', 'false_positive')),
  notes text not null default '',
  triggered_rules jsonb not null default '[]'::jsonb,
  top_signals jsonb not null default '[]'::jsonb,
  features jsonb not null default '{}'::jsonb
);

create index if not exists idx_transactions_created_at
  on public.transactions (created_at desc);

create index if not exists idx_transactions_risk_status
  on public.transactions (risk_level, review_status);

create index if not exists idx_transactions_card_created
  on public.transactions (card_last4, created_at desc);

create table if not exists public.app_settings (
  id integer primary key default 1 check (id = 1),
  review_threshold double precision not null default 0.35,
  block_threshold double precision not null default 0.70,
  updated_at timestamptz not null default now()
);

insert into public.app_settings (id, review_threshold, block_threshold)
values (1, 0.35, 0.70)
on conflict (id) do nothing;

create table if not exists public.audit_logs (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  actor text not null default 'analyst@local',
  role text not null default 'SOC Analyst',
  action text not null,
  target_ref text not null default '',
  source_ip text not null default '127.0.0.1',
  details text not null default ''
);

create index if not exists idx_audit_logs_created_at
  on public.audit_logs (created_at desc);
