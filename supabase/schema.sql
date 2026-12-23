create extension if not exists pgcrypto with schema extensions;

create table public.jogadores (
  id uuid primary key default gen_random_uuid(),
  apelido text not null,
  chave text not null unique,
  senha_hash text not null,
  personagem jsonb not null default '{}'::jsonb,
  criado_em timestamptz not null default now(),
  visto_em timestamptz not null default now(),
  erros int not null default 0,
  bloqueado_ate timestamptz
);
create table public.sessoes (
  token_hash text primary key,
  jogador_id uuid not null references public.jogadores(id) on delete cascade,
  criada_em timestamptz not null default now()
);
create index sessoes_jogador on public.sessoes(jogador_id);

-- Sem políticas: ninguém lê nem grava direto, só pelas funções abaixo.
alter table public.jogadores enable row level security;
alter table public.sessoes enable row level security;
revoke all on public.jogadores, public.sessoes from anon, authenticated;

create function public.nova_sessao(p_jogador uuid) returns text
language plpgsql security definer set search_path = '' as $$
declare t text := encode(extensions.gen_random_bytes(32), 'hex');
begin
  insert into public.sessoes(token_hash, jogador_id) values (encode(extensions.digest(t, 'sha256'), 'hex'), p_jogador);
  return t;
end $$;
revoke all on function public.nova_sessao(uuid) from public, anon, authenticated;

create function public.cadastrar(p_apelido text, p_senha text, p_personagem jsonb) returns json
language plpgsql security definer set search_path = '' as $$
declare a text := regexp_replace(btrim(coalesce(p_apelido, '')), '\s+', ' ', 'g'); novo uuid;
begin
  if char_length(a) < 2 or char_length(a) > 18 then return json_build_object('erro', 'O nome precisa ter de 2 a 18 letras.'); end if;
  if char_length(coalesce(p_senha, '')) < 6 or octet_length(p_senha) > 72 then return json_build_object('erro', 'A senha precisa ter pelo menos 6 caracteres.'); end if;
  if pg_column_size(p_personagem) > 4000 or jsonb_typeof(p_personagem) <> 'object' then return json_build_object('erro', 'Personagem inválido.'); end if;
  if (select count(*) from public.jogadores where criado_em > now() - interval '1 hour') >= 60 then return json_build_object('erro', 'Muitos cadastros agora. Tenta de novo mais tarde.'); end if;
  insert into public.jogadores(apelido, chave, senha_hash, personagem)
    values (a, lower(a), extensions.crypt(p_senha, extensions.gen_salt('bf', 10)), p_personagem)
    on conflict (chave) do nothing returning id into novo;
  if novo is null then return json_build_object('erro', 'Esse nome já existe. Escolhe outro.'); end if;
  return json_build_object('id', novo, 'apelido', a, 'personagem', p_personagem, 'token', public.nova_sessao(novo));
end $$;

create function public.entrar(p_apelido text, p_senha text) returns json
language plpgsql security definer set search_path = '' as $$
declare j public.jogadores;
begin
  select * into j from public.jogadores where chave = lower(regexp_replace(btrim(coalesce(p_apelido, '')), '\s+', ' ', 'g')) for update;
  if j.id is null then return json_build_object('erro', 'Nome ou senha errados.'); end if;
  if j.bloqueado_ate > now() then return json_build_object('erro', 'Muitas tentativas. Espera 15 minutos.'); end if;
  if j.senha_hash <> extensions.crypt(coalesce(p_senha, ''), j.senha_hash) then
    update public.jogadores set erros = case when erros >= 4 then 0 else erros + 1 end,
      bloqueado_ate = case when erros >= 4 then now() + interval '15 minutes' end where id = j.id;
    return json_build_object('erro', 'Nome ou senha errados.');
  end if;
  update public.jogadores set erros = 0, bloqueado_ate = null, visto_em = now() where id = j.id;
  return json_build_object('id', j.id, 'apelido', j.apelido, 'personagem', j.personagem, 'token', public.nova_sessao(j.id));
end $$;

create function public.salvar(p_token text, p_personagem jsonb) returns json
language plpgsql security definer set search_path = '' as $$
declare quem uuid;
begin
  select jogador_id into quem from public.sessoes where token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex');
  if quem is null then return json_build_object('erro', 'sessao'); end if;
  if p_personagem is not null and (pg_column_size(p_personagem) > 4000 or jsonb_typeof(p_personagem) <> 'object') then return json_build_object('erro', 'Personagem inválido.'); end if;
  update public.jogadores set personagem = coalesce(p_personagem, personagem), visto_em = now() where id = quem;
  return json_build_object('ok', true);
end $$;

create function public.sair(p_token text) returns void
language sql security definer set search_path = '' as $$
  delete from public.sessoes where token_hash = encode(extensions.digest(coalesce(p_token, ''), 'sha256'), 'hex');
$$;

create function public.galera() returns table (id uuid, apelido text, personagem jsonb, criado_em timestamptz, visto_em timestamptz)
language sql stable security definer set search_path = '' as $$
  select id, apelido, personagem, criado_em, visto_em from public.jogadores order by visto_em desc limit 500;
$$;

grant execute on function public.cadastrar(text, text, jsonb), public.entrar(text, text), public.salvar(text, jsonb), public.sair(text), public.galera() to anon, authenticated;
