-- MIA Leave Tracker: database setup
-- STEP 1: On the line marked "CHANGE ME" below, replace the text between the quotes with your own passcode.
--         Use a long passphrase (12+ characters). Keep the single quotes. Do not share this passcode in chat.
-- STEP 2: Paste this whole file into Supabase > SQL Editor and click Run.
-- It is safe to run more than once (running it again with a new passcode changes the passcode).

create extension if not exists pgcrypto with schema extensions;

-- Tables (locked: nobody can read or write them directly, only through the functions below)
create table if not exists public.mia_config (id int primary key default 1 check (id = 1), pass_hash text not null);
create table if not exists public.mia_emps (id text primary key, data jsonb not null);
create table if not exists public.mia_log  (id text primary key, data jsonb not null);

alter table public.mia_config enable row level security;
alter table public.mia_emps   enable row level security;
alter table public.mia_log    enable row level security;
revoke all on public.mia_config, public.mia_emps, public.mia_log from anon, authenticated;

-- Passcode (stored as a hash, not as plain text)
insert into public.mia_config (id, pass_hash)
values (1, extensions.crypt('Sunny-Teck-Parul-27', extensions.gen_salt('bf')))
on conflict (id) do update set pass_hash = excluded.pass_hash;

-- Passcode check (waits 1 second on a wrong guess to slow down guessing)
create or replace function public.mia_auth(p text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if p is null or not exists (select 1 from public.mia_config where pass_hash = extensions.crypt(p, pass_hash)) then
    perform pg_sleep(1);
    raise exception 'bad passcode';
  end if;
end $$;

create or replace function public.mia_get(p text) returns json
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform public.mia_auth(p);
  return json_build_object(
    'emps', coalesce((select json_agg(data order by id) from public.mia_emps), '[]'::json),
    'log',  coalesce((select json_agg(data order by id) from public.mia_log),  '[]'::json));
end $$;

create or replace function public.mia_put(p text, c text, r jsonb) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform public.mia_auth(p);
  if c not in ('emps','log') or r->>'id' is null then raise exception 'bad request'; end if;
  if c = 'emps' then
    insert into public.mia_emps (id, data) values (r->>'id', r) on conflict (id) do update set data = excluded.data;
  else
    insert into public.mia_log (id, data) values (r->>'id', r) on conflict (id) do update set data = excluded.data;
  end if;
end $$;

create or replace function public.mia_del(p text, c text, id text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform public.mia_auth(p);
  if c = 'emps' then delete from public.mia_emps where mia_emps.id = mia_del.id;
  elsif c = 'log' then delete from public.mia_log where mia_log.id = mia_del.id;
  else raise exception 'bad request'; end if;
end $$;

-- Weekly "keep awake" ping (touches the database, returns nothing private)
create or replace function public.mia_ping() returns text
language sql security definer set search_path = public as $$
  select 'ok ' || (select count(*) from public.mia_emps)::text;
$$;

-- Only these functions can be called from the web page
revoke all on function public.mia_auth(text) from public, anon, authenticated;
revoke all on function public.mia_get(text) from public;
revoke all on function public.mia_put(text, text, jsonb) from public;
revoke all on function public.mia_del(text, text, text) from public;
revoke all on function public.mia_ping() from public;
grant execute on function public.mia_get(text) to anon;
grant execute on function public.mia_put(text, text, jsonb) to anon;
grant execute on function public.mia_del(text, text, text) to anon;
grant execute on function public.mia_ping() to anon;

-- Starting data (from the original spreadsheet). Remove or edit inside the app afterwards.
insert into public.mia_emps (id, data) values
 ('e1', '{"id":"e1","name":"Kulshrestha, Parul","dn":"Parul","hire":"2018-10-08","vl":15,"sl":40}'),
 ('e2', '{"id":"e2","name":"Khattar, Khushboo","dn":"Khushboo","hire":"2021-06-07","vl":15,"sl":40}'),
 ('e3', '{"id":"e3","name":"Singh, Swati","dn":"Swati","hire":"2023-05-02","vl":10,"sl":40}'),
 ('e4', '{"id":"e4","name":"Joy Moste, Katharine","dn":"Kat","hire":"2022-04-01","vl":10,"sl":40}'),
 ('e5', '{"id":"e5","name":"Salugsugon, Grace","dn":"Grace","hire":"2022-08-01","vl":10,"sl":40}'),
 ('e6', '{"id":"e6","name":"Javier, Jaryl","dn":"Jaryl","hire":"2025-06-23","vl":5,"sl":40}'),
 ('e7', '{"id":"e7","name":"Wong, Daw Win","dn":"Daw Win","hire":"2026-07-20","vl":5,"sl":40}'),
 ('e8', '{"id":"e8","name":"Wong, Winnie","dn":"Winnie","hire":"2026-07-20","vl":5,"sl":40}')
on conflict (id) do nothing;

insert into public.mia_log (id, data) values
 ('l1', '{"id":"l1","emp":"e6","start":"2026-08-24","end":"2026-08-25","type":"Sick Leave","part":"","note":""}'),
 ('l2', '{"id":"l2","emp":"e6","start":"2026-08-26","end":"2026-08-26","type":"Sick Leave","part":3,"note":""}'),
 ('l3', '{"id":"l3","emp":"e6","start":"2026-08-10","end":"2026-08-12","type":"Vacation","part":"","note":""}')
on conflict (id) do nothing;
