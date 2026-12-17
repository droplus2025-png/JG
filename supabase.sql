-- Jaugeage : serveur de synchronisation (Supabase). À coller dans SQL Editor puis Run.
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.staff(
  id uuid primary key default gen_random_uuid(),
  name text not null,
  role text not null check (role in ('gerant','distributeur')),
  pin_hash text not null,
  active boolean not null default true,
  fails int not null default 0,
  locked_until timestamptz);
create table if not exists public.days(d date primary key, doc jsonb not null, updated_at timestamptz not null default now());
create table if not exists public.mvts(id text primary key, d date not null, t text not null default '', doc jsonb not null);
create index if not exists mvts_t on public.mvts(t desc);

alter table public.staff enable row level security;
alter table public.days  enable row level security;
alter table public.mvts  enable row level security;
revoke all on public.staff from anon, authenticated;
revoke insert, update, delete on public.days, public.mvts from anon, authenticated;
drop policy if exists "lecture days" on public.days;
drop policy if exists "lecture mvts" on public.mvts;
create policy "lecture days" on public.days for select to anon, authenticated using (true);
create policy "lecture mvts" on public.mvts for select to anon, authenticated using (true);

create or replace function public._auth(p_id uuid, p_pin text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare s public.staff%rowtype;
begin
  select * into s from public.staff where id = p_id and active;
  if not found then return jsonb_build_object('ok', false, 'err', 'AUTH'); end if;
  if s.locked_until is not null and s.locked_until > now() then
    return jsonb_build_object('ok', false, 'err', 'LOCKED'); end if;
  if s.pin_hash <> crypt(coalesce(p_pin, ''), s.pin_hash) then
    update public.staff set
      fails = case when fails + 1 >= 5 then 0 else fails + 1 end,
      locked_until = case when fails + 1 >= 5 then now() + interval '10 minutes' else locked_until end
    where id = p_id;
    return jsonb_build_object('ok', false, 'err', 'AUTH');
  end if;
  if s.fails <> 0 then update public.staff set fails = 0 where id = p_id; end if;
  return jsonb_build_object('ok', true, 'id', s.id, 'name', s.name, 'role', s.role);
end $$;
revoke all on function public._auth(uuid, text) from public, anon, authenticated;

create or replace function public.list_staff() returns jsonb language sql security definer
set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', id, 'name', name, 'role', role) order by name), '[]'::jsonb)
  from public.staff where active $$;

create or replace function public.bootstrap_gerant(p_name text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare nid uuid;
begin
  if exists (select 1 from public.staff) then return jsonb_build_object('ok', false, 'err', 'EXISTS'); end if;
  if coalesce(p_pin, '') !~ '^[0-9]{4,8}$' then return jsonb_build_object('ok', false, 'err', 'PIN'); end if;
  if length(btrim(coalesce(p_name, ''))) not between 1 and 40 then return jsonb_build_object('ok', false, 'err', 'NAME'); end if;
  insert into public.staff(name, role, pin_hash) values (btrim(p_name), 'gerant', crypt(p_pin, gen_salt('bf', 10))) returning id into nid;
  return jsonb_build_object('ok', true, 'id', nid);
end $$;

create or replace function public.login(p_id uuid, p_pin text) returns jsonb
language sql security definer set search_path = public, extensions as $$ select public._auth(p_id, p_pin) $$;

create or replace function public.save_day(p_id uuid, p_pin text, p_date date, p_doc jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare a jsonb;
begin
  a := public._auth(p_id, p_pin);
  if not (a->>'ok')::boolean then return a; end if;
  if a->>'role' <> 'gerant' then return jsonb_build_object('ok', false, 'err', 'FORBIDDEN'); end if;
  if p_date is null or jsonb_typeof(p_doc) <> 'object' or pg_column_size(p_doc) > 20000 then
    return jsonb_build_object('ok', false, 'err', 'DATA'); end if;
  insert into public.days(d, doc) values (p_date, p_doc)
  on conflict (d) do update set doc = excluded.doc, updated_at = now();
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.add_mvt(p_id uuid, p_pin text, p_doc jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare a jsonb; dd date; lit numeric;
begin
  a := public._auth(p_id, p_pin);
  if not (a->>'ok')::boolean then return a; end if;
  if jsonb_typeof(p_doc) <> 'object' or pg_column_size(p_doc) > 2000
     or coalesce(p_doc->>'id', '') = '' or length(p_doc->>'id') > 40
     or coalesce(p_doc->>'op', '') not in ('D', 'C', 'V') then
    return jsonb_build_object('ok', false, 'err', 'DATA'); end if;
  begin
    dd := (p_doc->>'d')::date; lit := (p_doc->>'l')::numeric;
  exception when others then return jsonb_build_object('ok', false, 'err', 'DATA');
  end;
  if lit is null or lit <= 0 or lit <> trunc(lit) or lit > 100000 then
    return jsonb_build_object('ok', false, 'err', 'DATA'); end if;
  if a->>'role' <> 'gerant' then
    if p_doc->>'op' not in ('C', 'V') then return jsonb_build_object('ok', false, 'err', 'FORBIDDEN'); end if;
    if abs(dd - current_date) > 1 then return jsonb_build_object('ok', false, 'err', 'DATE'); end if;
  end if;
  insert into public.mvts(id, d, t, doc)
  values (p_doc->>'id', dd, coalesce(p_doc->>'t', ''),
          p_doc || jsonb_build_object('u', a->>'id', 'un', a->>'name', 'r', case when a->>'role' = 'gerant' then 'G' else 'D' end))
  on conflict (id) do nothing;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.del_mvt(p_id uuid, p_pin text, p_mid text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare a jsonb;
begin
  a := public._auth(p_id, p_pin);
  if not (a->>'ok')::boolean then return a; end if;
  if a->>'role' <> 'gerant' then return jsonb_build_object('ok', false, 'err', 'FORBIDDEN'); end if;
  delete from public.mvts where id = p_mid;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.add_staff(p_id uuid, p_pin text, p_name text, p_role text, p_newpin text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare a jsonb;
begin
  a := public._auth(p_id, p_pin);
  if not (a->>'ok')::boolean then return a; end if;
  if a->>'role' <> 'gerant' then return jsonb_build_object('ok', false, 'err', 'FORBIDDEN'); end if;
  if coalesce(p_newpin, '') !~ '^[0-9]{4,8}$' then return jsonb_build_object('ok', false, 'err', 'PIN'); end if;
  if length(btrim(coalesce(p_name, ''))) not between 1 and 40 or p_role not in ('gerant', 'distributeur') then
    return jsonb_build_object('ok', false, 'err', 'NAME'); end if;
  insert into public.staff(name, role, pin_hash) values (btrim(p_name), p_role, crypt(p_newpin, gen_salt('bf', 10)));
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.set_staff_pin(p_id uuid, p_pin text, p_target uuid, p_newpin text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare a jsonb;
begin
  a := public._auth(p_id, p_pin);
  if not (a->>'ok')::boolean then return a; end if;
  if a->>'role' <> 'gerant' then return jsonb_build_object('ok', false, 'err', 'FORBIDDEN'); end if;
  if coalesce(p_newpin, '') !~ '^[0-9]{4,8}$' then return jsonb_build_object('ok', false, 'err', 'PIN'); end if;
  update public.staff set pin_hash = crypt(p_newpin, gen_salt('bf', 10)), fails = 0, locked_until = null where id = p_target and active;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.deactivate_staff(p_id uuid, p_pin text, p_target uuid) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare a jsonb;
begin
  a := public._auth(p_id, p_pin);
  if not (a->>'ok')::boolean then return a; end if;
  if a->>'role' <> 'gerant' or p_target = p_id then return jsonb_build_object('ok', false, 'err', 'FORBIDDEN'); end if;
  update public.staff set active = false where id = p_target;
  return jsonb_build_object('ok', true);
end $$;

grant execute on function public.list_staff(), public.bootstrap_gerant(text, text), public.login(uuid, text),
  public.save_day(uuid, text, date, jsonb), public.add_mvt(uuid, text, jsonb), public.del_mvt(uuid, text, text),
  public.add_staff(uuid, text, text, text, text), public.set_staff_pin(uuid, text, uuid, text),
  public.deactivate_staff(uuid, text, uuid) to anon, authenticated;
