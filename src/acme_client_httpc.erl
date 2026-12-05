%%%-------------------------------------------------------------------
%%% @copyright (C) 2025 EMQ Technologies Co., Ltd. All Rights Reserved.
%%%
%%% Licensed under the Apache License, Version 2.0 (the "License");
%%% you may not use this file except in compliance with the License.
%%% You may obtain a copy of the License at
%%%
%%%     http://www.apache.org/licenses/LICENSE-2.0
%%%
%%% Unless required by applicable law or agreed to in writing, software
%%% distributed under the License is distributed on an "AS IS" BASIS,
%%% WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
%%% See the License for the specific language governing permissions and
%%% limitations under the License.
%%%
%%%-------------------------------------------------------------------

-module(acme_client_httpc).
-moduledoc """
HTTP client for ACME client to contact ACME servers.
""".

-export([start/0, init/1, resolve_opts/1]).
-export([get/2, post/3, post/4]).

-export_type([opts/0]).

%% Request options
-type opts() :: #{
    timeout => timeout(),
    connect_timeout => timeout(),
    autoredirect => false,
    ssl => [ssl:tls_option()],
    ipfamily => inet | inet6 | inet6fb4
}.

-define(PROFILE, acme_client).

%% RFC 8555 section 6.1 requires every ACME request to carry a User-Agent
%% header, and recent Pebble builds reject requests without one with HTTP 400
%% "All requests MUST include a User-Agent header".
-define(USER_AGENT_HEADER, {"user-agent", "acme-erlang-client"}).

%% Per-request HTTP timeouts. The defaults are the budget for any single
%% ACME endpoint round-trip. 10s used to be the default but in practice
%% the `finalize` step (CSR submission → CA mints + signs the cert) can
%% exceed it on busy ACME servers — most reproducibly seen against Let's
%% Encrypt staging — leaving callers staring at a misleading
%% `{http_retry, timeout}` even when `directory` was reachable in well
%% under a second. 30s gives more headroom without giving up fail-fast
%% behaviour on genuinely stuck requests. Callers can override per
%% request by passing a `httpc_opts` map (with `timeout` and/or
%% `connect_timeout` keys) in the issuance request — `resolve_opts/1`
%% merges the override on top of these defaults.
-define(DEFAULT_OPTS, #{
    timeout => timer:seconds(30),
    connect_timeout => timer:seconds(30),
    autoredirect => false
}).

start() ->
    inets:start(httpc, [{profile, ?PROFILE}]),
    ok.

init(Opts0) ->
    Opts = [{ipfamily, maps:get(ipfamily, Opts0, inet6fb4)}],
    httpc:set_options(Opts, ?PROFILE),
    ok.

-doc """
Resolve HTTPS trust anchors and hostname verification options before sending requests.
Explicit `cacerts` and `cacertfile` options take precedence over the system store.
""".
-spec resolve_opts(opts()) -> {ok, opts()} | {error, #{cause := no_trust_store}}.
resolve_opts(Opts) ->
    Custom = maps:get(ssl, Opts, []),
    SSLOpts =
        Custom ++
            [Opt || {Name, _} = Opt <- default_ssl_opts(), not proplists:is_defined(Name, Custom)],
    case resolve_trust_store(SSLOpts) of
        {ok, Resolved} ->
            {ok, maps:merge(?DEFAULT_OPTS, Opts#{ssl => Resolved, autoredirect => false})};
        {error, _} = Error ->
            Error
    end.

default_ssl_opts() ->
    [
        {verify, verify_peer},
        {customize_hostname_check, [{match_fun, public_key:pkix_verify_hostname_match_fun(https)}]}
    ].

%% A new TCP connection must also authenticate the peer under these options.
full_handshake_opts(SSLOpts) ->
    Opts = lists:foldl(fun proplists:delete/2, SSLOpts, [
        reuse_session, reuse_sessions, session_tickets, use_ticket
    ]),
    NoTickets = [{session_tickets, disabled} | Opts],
    Versions =
        case proplists:lookup(versions, SSLOpts) of
            {versions, Explicit} -> Explicit;
            none -> proplists:get_value(supported, ssl:versions())
        end,
    case Versions of
        ['tlsv1.3'] -> NoTickets;
        _ -> [{reuse_sessions, false} | NoTickets]
    end.

resolve_trust_store(SSLOpts) ->
    case is_trust_store_needed(SSLOpts) andalso not is_trust_store_provided(SSLOpts) of
        false ->
            {ok, SSLOpts};
        true ->
            try public_key:cacerts_get() of
                [_ | _] = CAs -> {ok, [{cacerts, CAs} | SSLOpts]};
                [] -> {error, #{cause => no_trust_store}}
            catch
                _:_ -> {error, #{cause => no_trust_store}}
            end
    end.

is_trust_store_needed(SSLOpts) ->
    proplists:get_value(verify, SSLOpts) =/= verify_none.

is_trust_store_provided(SSLOpts) ->
    proplists:is_defined(cacerts, SSLOpts) orelse proplists:is_defined(cacertfile, SSLOpts).

-doc """
Send a GET request to the given URL.
Returns a reference to the request.
The caller should expect a message with the response in the format of
{http, {RequestId, Response}} where RequestId is the request id returned by the request and Response is the response from the server.
""".
-spec get(URL :: string(), Opts0 :: opts()) -> {ok, term()} | {error, term()}.
get(URL, Opts0) ->
    maybe
        {ok, Opts} ?= resolve_opts(Opts0),
        HttpOpts = http_opts(Opts),
        ReqOpts = [{body_format, binary}, {sync, false}],
        request(get, {URL, [?USER_AGENT_HEADER]}, HttpOpts, ReqOpts)
    end.

-doc """
Send a POST request to the given URL.
Returns a reference to the request.
The caller should expect a message with the response in the format of
{http, {RequestId, Response}} where RequestId is the request id returned by the request and Response is the response from the server.
""".
-spec post(URL :: string(), Body :: binary(), Opts0 :: opts()) -> {ok, term()} | {error, term()}.
post(URL, Body, Opts0) ->
    maybe
        {ok, Opts} ?= resolve_opts(Opts0),
        HttpOpts = http_opts(Opts),
        ReqOpts = [{body_format, binary}, {sync, false}],
        post(URL, Body, HttpOpts, ReqOpts)
    end.

post(URL, Body, HttpOpts, ReqOpts) ->
    ContentType = "application/jose+json",
    request(
        post,
        {URL, [?USER_AGENT_HEADER], ContentType, Body},
        HttpOpts,
        ReqOpts
    ).

%% httpc opens a fresh connection for requests with non-empty socket_opts.
%% Apply this to both methods, including calls with explicit request options.
request(Method, Request, HttpOpts, ReqOpts) ->
    Options =
        case proplists:get_value(socket_opts, ReqOpts, []) of
            [] -> lists:keystore(socket_opts, 1, ReqOpts, {socket_opts, [{nodelay, true}]});
            [_ | _] -> ReqOpts
        end,
    maybe
        {ok, SafeOpts} ?= handshake_http_opts(element(1, Request), HttpOpts),
        httpc:request(Method, Request, SafeOpts, Options, ?PROFILE)
    end.

handshake_http_opts(URL, HttpOpts) ->
    case proplists:lookup(ssl, HttpOpts) of
        {ssl, {Backend, SSLOpts}} when Backend =:= ssl; Backend =:= essl ->
            handshake_http_opts(URL, [{ssl, SSLOpts} | proplists:delete(ssl, HttpOpts)]);
        {ssl, SSLOpts} ->
            {ok, [{ssl, full_handshake_opts(SSLOpts)} | proplists:delete(ssl, HttpOpts)]};
        none ->
            %% Raw post/4 callers can also use plain HTTP.
            case uri_string:normalize(URL, [return_map]) of
                #{scheme := Scheme} when Scheme =:= "https"; Scheme =:= <<"https">> ->
                    maybe
                        {ok, SSL} ?= resolve_trust_store(default_ssl_opts()),
                        {ok, [{ssl, full_handshake_opts(SSL)} | HttpOpts]}
                    end;
                _ ->
                    {ok, HttpOpts}
            end
    end.

http_opts(Opts) ->
    maps:to_list(maps:without([ipfamily], Opts)).
