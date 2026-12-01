-- Mobile Shop PWA v1.6.0
-- Shared single-shop data model. Safe to apply to an empty project.
create extension if not exists pgcrypto;
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;
grant usage on schema private to authenticated;

create table if not exists public.shops (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(trim(name)) >= 2),
  owner_id uuid not null references auth.users(id) on delete restrict,
  created_at timestamptz not null default now()
);

create unique index if not exists shops_one_per_owner on public.shops(owner_id);

create table if not exists public.shop_members (
  shop_id uuid not null references public.shops(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null default 'viewer' check (role in ('owner','admin','viewer')),
  created_at timestamptz not null default now(),
  primary key (shop_id,user_id)
);

create unique index if not exists shop_members_one_shop_per_user on public.shop_members(user_id);

create table if not exists public.shop_records (
  shop_id uuid not null references public.shops(id) on delete cascade,
  collection text not null check (collection in ('items','sales','buys','electronic','profile')),
  record_id text not null,
  data jsonb not null default '{}'::jsonb,
  updated_by uuid references auth.users(id) on delete set null,
  updated_at timestamptz not null default now(),
  primary key (shop_id,collection,record_id)
);

create table if not exists public.shop_sequences (
  shop_id uuid not null references public.shops(id) on delete cascade,
  sequence_key text not null,
  value bigint not null default 0,
  primary key (shop_id,sequence_key)
);

create table if not exists public.shop_stock_movements (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.shops(id) on delete cascade,
  item_id text not null,
  movement_type text not null,
  quantity_delta numeric not null,
  reference_type text,
  reference_id text,
  note text,
  created_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);

create table if not exists public.shop_audit_logs (
  id bigint generated always as identity primary key,
  shop_id uuid not null references public.shops(id) on delete cascade,
  collection text not null,
  record_id text not null,
  action text not null check (action in ('INSERT','UPDATE','DELETE')),
  old_data jsonb,
  new_data jsonb,
  actor_id uuid references auth.users(id) on delete set null,
  occurred_at timestamptz not null default now()
);

create index if not exists shop_members_user_idx on public.shop_members(user_id);
create index if not exists shop_records_shop_collection_idx on public.shop_records(shop_id,collection);
create index if not exists shop_stock_movements_shop_created_idx on public.shop_stock_movements(shop_id,created_at desc);
create index if not exists shop_audit_logs_shop_occurred_idx on public.shop_audit_logs(shop_id,occurred_at desc);

alter table public.shops enable row level security;
alter table public.shop_members enable row level security;
alter table public.shop_records enable row level security;
alter table public.shop_sequences enable row level security;
alter table public.shop_stock_movements enable row level security;
alter table public.shop_audit_logs enable row level security;

-- SECURITY DEFINER membership helpers avoid recursive RLS policies on shop_members.
create or replace function private.is_shop_member(p_shop_id uuid)
returns boolean language sql stable security definer set search_path=pg_catalog,public as $$
  select exists(select 1 from public.shop_members m where m.shop_id=p_shop_id and m.user_id=auth.uid());
$$;
create or replace function private.is_shop_admin(p_shop_id uuid)
returns boolean language sql stable security definer set search_path=pg_catalog,public as $$
  select exists(select 1 from public.shop_members m where m.shop_id=p_shop_id and m.user_id=auth.uid() and m.role in ('owner','admin'));
$$;
create or replace function private.is_shop_owner(p_shop_id uuid)
returns boolean language sql stable security definer set search_path=pg_catalog,public as $$
  select exists(select 1 from public.shop_members m where m.shop_id=p_shop_id and m.user_id=auth.uid() and m.role='owner');
$$;
revoke all on function private.is_shop_member(uuid),private.is_shop_admin(uuid),private.is_shop_owner(uuid) from public,anon;
grant execute on function private.is_shop_member(uuid),private.is_shop_admin(uuid),private.is_shop_owner(uuid) to authenticated;

-- A user can create only a shop they own. The first owner membership is created
-- only for the authenticated owner of that shop.
drop policy if exists shops_select_member on public.shops;
create policy shops_select_member on public.shops for select to authenticated
using (owner_id=(select auth.uid()) or private.is_shop_member(id));
drop policy if exists shops_insert_owner on public.shops;
create policy shops_insert_owner on public.shops for insert to authenticated
with check (owner_id=(select auth.uid()));
drop policy if exists shops_update_owner on public.shops;
create policy shops_update_owner on public.shops for update to authenticated
using (owner_id=(select auth.uid())) with check (owner_id=(select auth.uid()));
drop policy if exists shops_delete_owner on public.shops;
create policy shops_delete_owner on public.shops for delete to authenticated
using (owner_id=(select auth.uid()));

drop policy if exists members_select_shop on public.shop_members;
create policy members_select_shop on public.shop_members for select to authenticated
using (user_id=(select auth.uid()) or private.is_shop_admin(shop_id));
drop policy if exists members_insert_owner on public.shop_members;
create policy members_insert_owner on public.shop_members for insert to authenticated
with check (
  exists(select 1 from public.shops s where s.id=shop_id and s.owner_id=(select auth.uid()))
  and (user_id=(select auth.uid()) and role='owner' or private.is_shop_owner(shop_id))
);
drop policy if exists members_update_owner on public.shop_members;
create policy members_update_owner on public.shop_members for update to authenticated
using (private.is_shop_owner(shop_id))
with check (private.is_shop_owner(shop_id));
drop policy if exists members_delete_owner on public.shop_members;
create policy members_delete_owner on public.shop_members for delete to authenticated
using (private.is_shop_owner(shop_id));

drop policy if exists records_select_member on public.shop_records;
create policy records_select_member on public.shop_records for select to authenticated
using (private.is_shop_admin(shop_records.shop_id) or (collection in ('items','profile') and private.is_shop_member(shop_records.shop_id)));
drop policy if exists records_insert_admin on public.shop_records;
create policy records_insert_admin on public.shop_records for insert to authenticated
with check (private.is_shop_admin(shop_records.shop_id));
drop policy if exists records_update_admin on public.shop_records;
create policy records_update_admin on public.shop_records for update to authenticated
using (private.is_shop_admin(shop_records.shop_id))
with check (private.is_shop_admin(shop_records.shop_id));
drop policy if exists records_delete_admin on public.shop_records;
create policy records_delete_admin on public.shop_records for delete to authenticated
using (private.is_shop_admin(shop_records.shop_id));

-- Sequence rows are writable only by the shop owner/admin.
drop policy if exists sequences_admin on public.shop_sequences;
create policy sequences_admin on public.shop_sequences for all to authenticated
using (private.is_shop_admin(shop_sequences.shop_id))
with check (private.is_shop_admin(shop_sequences.shop_id));

drop policy if exists stock_select_admin on public.shop_stock_movements;
create policy stock_select_admin on public.shop_stock_movements for select to authenticated
using (private.is_shop_admin(shop_stock_movements.shop_id));
drop policy if exists audit_select_admin on public.shop_audit_logs;
create policy audit_select_admin on public.shop_audit_logs for select to authenticated
using (private.is_shop_admin(shop_audit_logs.shop_id));

grant select,insert,update,delete on public.shops,public.shop_members,public.shop_records,public.shop_sequences to authenticated;
grant select on public.shop_stock_movements,public.shop_audit_logs to authenticated;

-- Audit trail and automatic stock ledger for every item quantity change.
create or replace function private.capture_shop_record_change()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_shop uuid;
  v_collection text;
  v_record text;
  v_old jsonb;
  v_new jsonb;
  v_delta numeric := 0;
  v_reason text;
begin
  if tg_op='DELETE' then
    v_shop:=old.shop_id; v_collection:=old.collection; v_record:=old.record_id; v_old:=old.data; v_new:=null;
  else
    v_shop:=new.shop_id; v_collection:=new.collection; v_record:=new.record_id; v_new:=new.data;
    if tg_op='UPDATE' then v_old:=old.data; end if;
  end if;
  insert into public.shop_audit_logs(shop_id,collection,record_id,action,old_data,new_data,actor_id)
  values(v_shop,v_collection,v_record,tg_op,v_old,v_new,auth.uid());
  if v_collection='items' then
    if tg_op='INSERT' then v_delta:=coalesce((v_new->>'qty')::numeric,0);
    elsif tg_op='DELETE' then v_delta:=-coalesce((v_old->>'qty')::numeric,0);
    else v_delta:=coalesce((v_new->>'qty')::numeric,0)-coalesce((v_old->>'qty')::numeric,0); end if;
    if v_delta<>0 then
      v_reason:=coalesce(nullif(current_setting('app.stock_reason',true),''),'adjustment');
      insert into public.shop_stock_movements(shop_id,item_id,movement_type,quantity_delta,reference_type,reference_id,note,created_by)
      values(v_shop,v_record,v_reason,v_delta,case when v_reason in ('sale','sale_return','sale_edit') then 'sale' when v_reason in ('purchase','purchase_delete') then 'purchase' else 'item' end,nullif(current_setting('app.stock_reference',true),''),'تسجيل آلي من حركة المخزون',auth.uid());
    end if;
  end if;
  if tg_op='DELETE' then return old; else return new; end if;
end;
$$;
revoke all on function private.capture_shop_record_change() from public,anon,authenticated;
drop trigger if exists shop_records_audit_stock on public.shop_records;
create trigger shop_records_audit_stock after insert or update or delete on public.shop_records
for each row execute function private.capture_shop_record_change();

create or replace function public.create_sale_atomic(p_shop_id uuid,p_sale jsonb)
returns jsonb language plpgsql security invoker set search_path=pg_catalog,public as $$
declare v_line jsonb; v_item jsonb; v_qty numeric; v_no bigint; v_sale jsonb;
begin
  if not private.is_shop_admin(p_shop_id) then raise exception 'not authorized'; end if;
  if jsonb_typeof(p_sale->'lines')<>'array' or jsonb_array_length(p_sale->'lines')=0 then raise exception 'invoice lines are required'; end if;
  insert into public.shop_sequences(shop_id,sequence_key,value) values(p_shop_id,'sales',(select coalesce(max((data->>'no')::bigint),0)+1 from public.shop_records where shop_id=p_shop_id and collection='sales'))
  on conflict(shop_id,sequence_key) do update set value=greatest(public.shop_sequences.value+1,(select coalesce(max((data->>'no')::bigint),0)+1 from public.shop_records where shop_id=p_shop_id and collection='sales')) returning value into v_no;
  v_sale:=jsonb_set(p_sale,'{no}',to_jsonb(v_no),true);
  perform set_config('app.stock_reason','sale',true);
  perform set_config('app.stock_reference',coalesce(v_sale->>'id',''),true);
  for v_line in select value from jsonb_array_elements(v_sale->'lines') loop
    v_qty:=coalesce((v_line->>'qty')::numeric,0);
    if v_qty<=0 then raise exception 'invalid item quantity'; end if;
    select data into v_item from public.shop_records where shop_id=p_shop_id and collection='items' and record_id=v_line->>'itemId' for update;
    if not found then raise exception 'item not found: %',v_line->>'itemId'; end if;
    if coalesce((v_item->>'qty')::numeric,0)<v_qty then raise exception 'insufficient stock for %',v_line->>'name'; end if;
    update public.shop_records set data=jsonb_set(data,'{qty}',to_jsonb((data->>'qty')::numeric-v_qty),true),updated_by=auth.uid(),updated_at=now()
    where shop_id=p_shop_id and collection='items' and record_id=v_line->>'itemId';
  end loop;
  insert into public.shop_records(shop_id,collection,record_id,data,updated_by)
  values(p_shop_id,'sales',v_sale->>'id',v_sale,auth.uid());
  return v_sale;
end; $$;

create or replace function public.delete_sale_atomic(p_shop_id uuid,p_sale_id text)
returns boolean language plpgsql security invoker set search_path=pg_catalog,public as $$
declare v_sale jsonb; v_line jsonb; v_item jsonb; v_qty numeric;
begin
  if not private.is_shop_admin(p_shop_id) then raise exception 'not authorized'; end if;
  select data into v_sale from public.shop_records where shop_id=p_shop_id and collection='sales' and record_id=p_sale_id for update;
  if not found then return false; end if;
  perform set_config('app.stock_reason','sale_return',true);perform set_config('app.stock_reference',p_sale_id,true);
  for v_line in select value from jsonb_array_elements(coalesce(v_sale->'lines','[]'::jsonb)) loop
    v_qty:=coalesce((v_line->>'qty')::numeric,0);
    select data into v_item from public.shop_records where shop_id=p_shop_id and collection='items' and record_id=v_line->>'itemId' for update;
    if found then update public.shop_records set data=jsonb_set(data,'{qty}',to_jsonb(coalesce((data->>'qty')::numeric,0)+v_qty),true),updated_by=auth.uid(),updated_at=now() where shop_id=p_shop_id and collection='items' and record_id=v_line->>'itemId'; end if;
  end loop;
  delete from public.shop_records where shop_id=p_shop_id and collection='sales' and record_id=p_sale_id;
  return true;
end; $$;

create or replace function public.save_purchase_atomic(p_shop_id uuid,p_purchase jsonb,p_previous_qty numeric default 0)
returns jsonb language plpgsql security invoker set search_path=pg_catalog,public as $$
declare v_old jsonb; v_item jsonb; v_old_qty numeric:=0; v_qty numeric; v_delta numeric; v_item_id text;
begin
  if not private.is_shop_admin(p_shop_id) then raise exception 'not authorized'; end if;
  v_item_id:=p_purchase->>'itemId';v_qty:=coalesce((p_purchase->>'qty')::numeric,0);
  if v_qty<=0 then raise exception 'invalid purchase quantity'; end if;
  select data into v_old from public.shop_records where shop_id=p_shop_id and collection='buys' and record_id=p_purchase->>'id' for update;
  if found then v_old_qty:=coalesce((v_old->>'qty')::numeric,0); if v_old->>'itemId'<>v_item_id then raise exception 'purchase item cannot be changed'; end if; end if;
  select data into v_item from public.shop_records where shop_id=p_shop_id and collection='items' and record_id=v_item_id for update;
  if not found then raise exception 'item not found'; end if;
  v_delta:=v_qty-v_old_qty;
  if coalesce((v_item->>'qty')::numeric,0)+v_delta<0 then raise exception 'purchase adjustment would make stock negative'; end if;
  perform set_config('app.stock_reason','purchase',true);perform set_config('app.stock_reference',p_purchase->>'id',true);
  update public.shop_records set data=jsonb_set(jsonb_set(data,'{qty}',to_jsonb(coalesce((data->>'qty')::numeric,0)+v_delta),true),'{cost}',coalesce(p_purchase->'cost','0'::jsonb),true),updated_by=auth.uid(),updated_at=now()
  where shop_id=p_shop_id and collection='items' and record_id=v_item_id;
  insert into public.shop_records(shop_id,collection,record_id,data,updated_by) values(p_shop_id,'buys',p_purchase->>'id',p_purchase,auth.uid())
  on conflict(shop_id,collection,record_id) do update set data=excluded.data,updated_by=auth.uid(),updated_at=now();
  return p_purchase;
end; $$;

create or replace function public.delete_purchase_atomic(p_shop_id uuid,p_purchase_id text)
returns boolean language plpgsql security invoker set search_path=pg_catalog,public as $$
declare v_purchase jsonb; v_item jsonb; v_qty numeric; v_item_id text;
begin
  if not private.is_shop_admin(p_shop_id) then raise exception 'not authorized'; end if;
  select data into v_purchase from public.shop_records where shop_id=p_shop_id and collection='buys' and record_id=p_purchase_id for update;
  if not found then return false; end if;
  v_item_id:=v_purchase->>'itemId';v_qty:=coalesce((v_purchase->>'qty')::numeric,0);
  select data into v_item from public.shop_records where shop_id=p_shop_id and collection='items' and record_id=v_item_id for update;
  if found then
    if coalesce((v_item->>'qty')::numeric,0)<v_qty then raise exception 'cannot remove purchase: units have already been sold'; end if;
    perform set_config('app.stock_reason','purchase_delete',true);perform set_config('app.stock_reference',p_purchase_id,true);
    update public.shop_records set data=jsonb_set(data,'{qty}',to_jsonb((data->>'qty')::numeric-v_qty),true),updated_by=auth.uid(),updated_at=now() where shop_id=p_shop_id and collection='items' and record_id=v_item_id;
  end if;
  delete from public.shop_records where shop_id=p_shop_id and collection='buys' and record_id=p_purchase_id;
  return true;
end; $$;

create or replace function public.update_sale_atomic(p_shop_id uuid,p_sale jsonb)
returns jsonb language plpgsql security invoker set search_path=pg_catalog,public as $$
declare v_old jsonb; v_item_id text; v_delta numeric; v_item jsonb; v_no bigint;
begin
  if not private.is_shop_admin(p_shop_id) then raise exception 'not authorized'; end if;
  select data into v_old from public.shop_records where shop_id=p_shop_id and collection='sales' and record_id=p_sale->>'id' for update;
  if not found then raise exception 'sale not found'; end if;
  perform set_config('app.stock_reason','sale_edit',true);perform set_config('app.stock_reference',p_sale->>'id',true);
  for v_item_id,v_delta in
    select z.item_id,sum(z.new_qty)-sum(z.old_qty) from (
      select value->>'itemId' item_id,0::numeric new_qty,coalesce((value->>'qty')::numeric,0) old_qty from jsonb_array_elements(coalesce(v_old->'lines','[]'::jsonb))
      union all
      select value->>'itemId' item_id,coalesce((value->>'qty')::numeric,0) new_qty,0::numeric old_qty from jsonb_array_elements(coalesce(p_sale->'lines','[]'::jsonb))
    ) z group by z.item_id
  loop
    select data into v_item from public.shop_records where shop_id=p_shop_id and collection='items' and record_id=v_item_id for update;
    if not found then raise exception 'item not found: %',v_item_id; end if;
    if v_delta>coalesce((v_item->>'qty')::numeric,0) then raise exception 'insufficient stock for edited invoice'; end if;
    update public.shop_records set data=jsonb_set(data,'{qty}',to_jsonb(coalesce((data->>'qty')::numeric,0)-v_delta),true),updated_by=auth.uid(),updated_at=now() where shop_id=p_shop_id and collection='items' and record_id=v_item_id;
  end loop;
  update public.shop_records set data=p_sale,updated_by=auth.uid(),updated_at=now() where shop_id=p_shop_id and collection='sales' and record_id=p_sale->>'id';
  return p_sale;
end; $$;

grant execute on function public.create_sale_atomic(uuid,jsonb) to authenticated;
grant execute on function public.delete_sale_atomic(uuid,text) to authenticated;
grant execute on function public.save_purchase_atomic(uuid,jsonb,numeric) to authenticated;
grant execute on function public.delete_purchase_atomic(uuid,text) to authenticated;
grant execute on function public.update_sale_atomic(uuid,jsonb) to authenticated;
revoke all on function public.create_sale_atomic(uuid,jsonb) from public,anon;
revoke all on function public.delete_sale_atomic(uuid,text) from public,anon;
revoke all on function public.save_purchase_atomic(uuid,jsonb,numeric) from public,anon;
revoke all on function public.delete_purchase_atomic(uuid,text) from public,anon;
revoke all on function public.update_sale_atomic(uuid,jsonb) from public,anon;
grant execute on function public.create_sale_atomic(uuid,jsonb) to authenticated;
grant execute on function public.delete_sale_atomic(uuid,text) to authenticated;
grant execute on function public.save_purchase_atomic(uuid,jsonb,numeric) to authenticated;
grant execute on function public.delete_purchase_atomic(uuid,text) to authenticated;
grant execute on function public.update_sale_atomic(uuid,jsonb) to authenticated;
revoke execute on function public.rls_auto_enable() from public,anon,authenticated;

-- Enable Realtime for cross-device refreshes.
do $$ begin
  if not exists(select 1 from pg_publication_tables where pubname='supabase_realtime' and schemaname='public' and tablename='shop_records') then
    alter publication supabase_realtime add table public.shop_records;
  end if;
end $$;

-- Compatibility for legacy invoices that predate the multi-line `lines` array.
create or replace function public.delete_sale_atomic(p_shop_id uuid,p_sale_id text)
returns boolean language plpgsql security invoker set search_path=pg_catalog,public as $$
declare v_sale jsonb; v_line jsonb; v_item jsonb; v_qty numeric; v_lines jsonb;
begin
 if not private.is_shop_admin(p_shop_id) then raise exception 'not authorized'; end if;
 select data into v_sale from public.shop_records where shop_id=p_shop_id and collection='sales' and record_id=p_sale_id for update;
 if not found then return false; end if;
 v_lines:=coalesce(v_sale->'lines','[]'::jsonb);
 if jsonb_array_length(v_lines)=0 and v_sale ? 'itemId' then
  v_lines:=jsonb_build_array(jsonb_build_object('itemId',v_sale->>'itemId','qty',coalesce(v_sale->'qty','0'::jsonb)));
 end if;
 perform set_config('app.stock_reason','sale_return',true); perform set_config('app.stock_reference',p_sale_id,true);
 for v_line in select value from jsonb_array_elements(v_lines) loop
  v_qty:=coalesce((v_line->>'qty')::numeric,0);
  select data into v_item from public.shop_records where shop_id=p_shop_id and collection='items' and record_id=v_line->>'itemId' for update;
  if found then update public.shop_records set data=jsonb_set(data,'{qty}',to_jsonb(coalesce((data->>'qty')::numeric,0)+v_qty),true),updated_by=auth.uid(),updated_at=now()
   where shop_id=p_shop_id and collection='items' and record_id=v_line->>'itemId'; end if;
 end loop;
 delete from public.shop_records where shop_id=p_shop_id and collection='sales' and record_id=p_sale_id;
 return true;
end; $$;

create or replace function public.update_sale_atomic(p_shop_id uuid,p_sale jsonb)
returns jsonb language plpgsql security invoker set search_path=pg_catalog,public as $$
declare v_old jsonb; v_item_id text; v_delta numeric; v_item jsonb; v_old_lines jsonb; v_new_lines jsonb;
begin
 if not private.is_shop_admin(p_shop_id) then raise exception 'not authorized'; end if;
 select data into v_old from public.shop_records where shop_id=p_shop_id and collection='sales' and record_id=p_sale->>'id' for update;
 if not found then raise exception 'sale not found'; end if;
 v_old_lines:=coalesce(v_old->'lines','[]'::jsonb);
 if jsonb_array_length(v_old_lines)=0 and v_old ? 'itemId' then
  v_old_lines:=jsonb_build_array(jsonb_build_object('itemId',v_old->>'itemId','qty',coalesce(v_old->'qty','0'::jsonb)));
 end if;
 v_new_lines:=coalesce(p_sale->'lines','[]'::jsonb);
 if jsonb_array_length(v_new_lines)=0 and p_sale ? 'itemId' then
  v_new_lines:=jsonb_build_array(jsonb_build_object('itemId',p_sale->>'itemId','qty',coalesce(p_sale->'qty','0'::jsonb)));
 end if;
 perform set_config('app.stock_reason','sale_edit',true); perform set_config('app.stock_reference',p_sale->>'id',true);
 for v_item_id,v_delta in
  select z.item_id,sum(z.new_qty)-sum(z.old_qty) from (
   select value->>'itemId' item_id,0::numeric new_qty,coalesce((value->>'qty')::numeric,0) old_qty from jsonb_array_elements(v_old_lines)
   union all
   select value->>'itemId' item_id,coalesce((value->>'qty')::numeric,0) new_qty,0::numeric old_qty from jsonb_array_elements(v_new_lines)
  ) z group by z.item_id
 loop
  select data into v_item from public.shop_records where shop_id=p_shop_id and collection='items' and record_id=v_item_id for update;
  if not found then raise exception 'item not found: %',v_item_id; end if;
  if v_delta>coalesce((v_item->>'qty')::numeric,0) then raise exception 'insufficient stock for edited invoice'; end if;
  update public.shop_records set data=jsonb_set(data,'{qty}',to_jsonb(coalesce((data->>'qty')::numeric,0)-v_delta),true),updated_by=auth.uid(),updated_at=now()
  where shop_id=p_shop_id and collection='items' and record_id=v_item_id;
 end loop;
 update public.shop_records set data=p_sale,updated_by=auth.uid(),updated_at=now() where shop_id=p_shop_id and collection='sales' and record_id=p_sale->>'id';
 return p_sale;
end; $$;
revoke all on function public.delete_sale_atomic(uuid,text) from public,anon;
revoke all on function public.update_sale_atomic(uuid,jsonb) from public,anon;
grant execute on function public.delete_sale_atomic(uuid,text) to authenticated;
grant execute on function public.update_sale_atomic(uuid,jsonb) to authenticated;

do $$ begin
 if to_regprocedure('public.rls_auto_enable()') is not null then
  execute 'revoke execute on function public.rls_auto_enable() from public,anon,authenticated';
 end if;
end $$;
