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
-module(acme_client_validation_SUITE).

-compile([export_all, nowarn_export_all]).

-include_lib("stdlib/include/assert.hrl").
-include_lib("public_key/include/public_key.hrl").

all() ->
    [
        t_https_trust,
        t_keep_alive_trust,
        t_issuance_http_options,
        t_no_trust_store,
        t_default_trust_once,
        t_cacertfile,
        t_https_urls,
        t_https_redirect,
        t_certificate_key_ec,
        t_certificate_key_rsa
    ].

init_per_suite(Config) ->
    {ok, _} = application:ensure_all_started(ssl),
    {ok, _} = application:ensure_all_started(inets),
    {ok, _} = application:ensure_all_started(acme_client),
    ok = acme_client_httpc:start(),
    Config.

end_per_suite(_Config) ->
    ok.

-doc "HTTPS requests verify the server and accept explicit trust anchors.".
t_https_trust(_Config) ->
    {Cert, Key, CAs} = certificate(ec),
    {_, _, UntrustedCAs} = certificate(ec),
    with_system_cacerts(fun() -> UntrustedCAs end, fun() ->
        with_https(Cert, Key, fun(URL) ->
            lists:foreach(
                fun(Method) ->
                    ?assertMatch({error, {failed_connect, _}}, request(Method, URL, #{})),
                    Trusted = #{ssl => [{verify, verify_peer}, {cacerts, CAs}]},
                    ?assertMatch({ok, {{_, 200, _}, _, _}}, request(Method, URL, Trusted)),
                    WrongHost = #{
                        ssl => [
                            {verify, verify_peer},
                            {cacerts, CAs},
                            {server_name_indication, "other.example"}
                        ]
                    },
                    ?assertMatch({error, {failed_connect, _}}, request(Method, URL, WrongHost)),
                    ?assertMatch(
                        {ok, {{_, 200, _}, _, _}},
                        request(Method, URL, #{ssl => [{verify, verify_none}]})
                    )
                end,
                [get, post]
            )
        end)
    end).

-doc "Each issuance authenticates the peer when the directory supports HTTP keep-alive.".
t_keep_alive_trust(Config) ->
    Dir = proplists:get_value(priv_dir, Config),
    ok = file:write_file(filename:join(Dir, "directory.json"), <<"{}">>),
    {Cert, Key, CAs} = certificate(ec),
    {_, _, DefaultCAs} = certificate(ec),
    TLS = [{cert, Cert}, {key, {'ECPrivateKey', public_key:der_encode('ECPrivateKey', Key)}}],
    {ok, Server} = inets:start(httpd, [
        {server_name, "localhost"},
        {bind_address, {127, 0, 0, 1}},
        {port, 0},
        {server_root, Dir},
        {document_root, Dir},
        {keep_alive, true},
        {socket_type, {ssl, TLS}},
        {mime_types, [{"json", "application/json"}]}
    ]),
    try
        [{port, Port}] = httpd:info(Server, [port]),
        URL = "https://localhost:" ++ integer_to_list(Port) ++ "/directory.json",
        with_system_cacerts(fun() -> DefaultCAs end, fun() ->
            lists:foreach(
                fun(Version) ->
                    Opts = #{ssl => [{cacerts, CAs}, {versions, [Version]}]},
                    {ok, {{_, 200, _}, _, <<"{}">>}} = request(get, URL, Opts),
                    Request = (issuance_request(URL))#{
                        httpc_opts => #{ssl => [{versions, [Version]}]}
                    },
                    {error, #{reason := {failed_connect, Attempts}}} = acme_client_issuance:run(
                        Request, 5000
                    ),
                    ?assertMatch(
                        {inet, _, {tls_alert, {unknown_ca, _}}}, lists:keyfind(inet, 1, Attempts)
                    )
                end,
                ['tlsv1.2', 'tlsv1.3']
            )
        end)
    after
        inets:stop(httpd, Server)
    end.

-doc "Issuance uses HTTP TLS options supplied by the caller.".
t_issuance_http_options(_Config) ->
    {Cert, Key, CAs} = certificate(ec),
    {_, _, UntrustedCAs} = certificate(ec),
    with_system_cacerts(fun() -> UntrustedCAs end, fun() ->
        with_https(Cert, Key, fun(URL) ->
            Request = #{
                dir_url => URL,
                domains => ["localhost"],
                challenge_fn => fun(_) -> ok end
            },
            ?assertMatch(
                {error, #{cause := http_retry_unrecoverable}},
                acme_client_issuance:run(Request, 5000)
            ),
            ?assertMatch(
                {error, #{cause := bad_directory_response}},
                acme_client_issuance:run(
                    Request#{
                        httpc_opts => #{ssl => [{verify, verify_peer}, {cacerts, CAs}]}
                    },
                    5000
                )
            )
        end)
    end).

-doc "Return a clear error before issuance when the default trust store is unavailable.".
t_no_trust_store(_Config) ->
    lists:foreach(
        fun(Load) ->
            with_system_cacerts(Load, fun() ->
                ?assertEqual(
                    {error, #{cause => no_trust_store}},
                    acme_client_issuance:run(issuance_request("https://localhost/dir"), 5000)
                ),
                ?assertEqual(1, meck:num_calls(public_key, cacerts_get, []))
            end)
        end,
        [fun() -> erlang:error(function_clause) end, fun() -> [] end]
    ).

-doc "Resolve the default trust anchors once for multiple issuance requests.".
t_default_trust_once(_Config) ->
    {Cert, Key, CAs} = certificate(ec),
    with_system_cacerts(fun() -> CAs end, fun() ->
        Response = fun(URL) ->
            Body = json:encode(
                maps:from_list([
                    {Name, list_to_binary(URL)}
                 || Name <- [<<"newNonce">>, <<"newAccount">>, <<"newOrder">>, <<"revokeCert">>]
                ])
            ),
            json_response(Body)
        end,
        with_https_response(Cert, Key, Response, fun(URL) ->
            ?assertMatch(
                {error, #{cause := missing_nonce}},
                acme_client_issuance:run(issuance_request(URL), 5000)
            ),
            ?assertEqual(1, meck:num_calls(public_key, cacerts_get, []))
        end)
    end).

-doc "Custom CA files verify wildcard HTTPS certificates without a system trust store.".
t_cacertfile(Config) ->
    {Cert, Key, CAs} = certificate(ec, "*.example.com"),
    CAFile = filename:join(proplists:get_value(priv_dir, Config), "https-ca.pem"),
    ok = file:write_file(
        CAFile, public_key:pem_encode([{'Certificate', DER, not_encrypted} || DER <- CAs])
    ),
    with_system_cacerts(fun() -> erlang:error(no_system_store) end, fun() ->
        with_https(Cert, Key, fun(URL) ->
            Opts = #{ssl => [{cacertfile, CAFile}, {server_name_indication, "a.example.com"}]},
            lists:foreach(
                fun(Method) ->
                    ?assertMatch({ok, {{_, 200, _}, _, _}}, request(Method, URL, Opts))
                end,
                [get, post]
            ),
            ?assertMatch(
                {error, #{cause := bad_directory_response}},
                acme_client_issuance:run((issuance_request(URL))#{httpc_opts => Opts}, 5000)
            ),
            ?assertEqual(0, meck:num_calls(public_key, cacerts_get, []))
        end)
    end).

-doc "Require HTTPS for the directory and server-provided ACME endpoints.".
t_https_urls(_Config) ->
    lists:foreach(
        fun(URL) ->
            ?assertEqual({error, bad_url}, acme_client_issuance:run(issuance_request(URL), 5000))
        end,
        [
            "http://localhost/dir",
            <<"http://localhost/dir">>,
            "ftp://localhost/dir",
            "localhost/dir",
            "https:///dir",
            "https://",
            <<>>
        ]
    ),
    {Cert, Key, CAs} = certificate(ec),
    Response = fun(_URL) ->
        json_response(
            json:encode(#{
                <<"newNonce">> => <<"http://localhost/nonce">>,
                <<"newAccount">> => <<"https://localhost/account">>,
                <<"newOrder">> => <<"https://localhost/order">>,
                <<"revokeCert">> => <<"https://localhost/revoke">>
            })
        )
    end,
    with_https_response(Cert, Key, Response, fun(URL) ->
        Request = (issuance_request(URL))#{httpc_opts => #{ssl => [{cacerts, CAs}]}},
        ?assertMatch({error, #{cause := bad_url}}, acme_client_issuance:run(Request, 5000))
    end),
    Data = #{
        new_acc_url => "http://localhost/account",
        contact => [],
        acc_key => fun() -> Key end,
        acc_url => undefined,
        nonce => <<"test-nonce">>,
        httpc_opts => #{ssl => [{cacerts, CAs}]}
    },
    ?assertMatch(
        {keep_state, _, {next_event, internal, {abort, #{cause := bad_url}}}},
        acme_client_issuance:s3_account(enter, s2_nonce, Data)
    ).

-doc "Return redirect responses without following them.".
t_https_redirect(_Config) ->
    {Cert, Key, CAs} = certificate(ec),
    Response = fun(_URL) ->
        <<"HTTP/1.1 302 Found\r\nLocation: http://localhost:1/dir\r\nContent-Length: 0\r\nConnection: close\r\n\r\n">>
    end,
    with_https_response(Cert, Key, Response, fun(URL) ->
        Opts = #{ssl => [{cacerts, CAs}], autoredirect => true},
        ?assertMatch({ok, {{_, 302, _}, _, _}}, request(get, URL, Opts))
    end).

issuance_request(URL) ->
    #{dir_url => URL, domains => ["localhost"], challenge_fn => fun(_) -> ok end}.

with_system_cacerts(Load, Fun) ->
    ok = meck:new(public_key, [passthrough, unstick, no_link]),
    try
        ok = meck:expect(public_key, cacerts_get, Load),
        Fun()
    after
        meck:unload(public_key)
    end.

-doc "Validate EC certificate keys with and without chain trust anchors.".
t_certificate_key_ec(_Config) ->
    check_certificate_key(ec).

-doc "Validate RSA certificate keys with and without chain trust anchors.".
t_certificate_key_rsa(_Config) ->
    check_certificate_key(rsa).

check_certificate_key(Type) ->
    {DER, Key, CAs} = certificate(Type),
    Cert = public_key:pkix_decode_cert(DER, otp),
    WrongKey = acme_client_lib:generate_key(Type),
    OtherType =
        case Type of
            ec -> rsa;
            rsa -> ec
        end,
    OtherKey = acme_client_lib:generate_key(OtherType),
    [RootDER | _] = CAs,
    Root = public_key:pkix_decode_cert(RootDER, otp),
    lists:foreach(
        fun(Trust) ->
            lists:foreach(
                fun(BadKey) ->
                    ?assertMatch(
                        {keep_state, _, {next_event, internal, {abort, #{cause := key_mismatch}}}},
                        validate_certificate(DER, BadKey, Trust)
                    )
                end,
                [WrongKey, OtherKey]
            ),
            Ref = make_ref(),
            Data = validation_data(Key, Trust, Ref),
            ?assertMatch(
                {stop, normal, _},
                acme_client_issuance:s11_certificate(
                    internal, {validate_ders, fun() -> [DER] end}, Data
                )
            ),
            receive
                {Ref, {ok, #{cert_chain := [Cert]}}} -> ok
            after 1000 -> ct:fail(no_certificate_result)
            end
        end,
        [[], [Root]]
    ),
    {UnrelatedDER, _, _} = certificate(ec),
    Unrelated = public_key:pkix_decode_cert(UnrelatedDER, otp),
    ?assertMatch(
        {keep_state, _, {next_event, internal, {abort, #{cause := unknown_ca}}}},
        validate_certificate(DER, Key, [Unrelated])
    ).

validate_certificate(DER, Key, CAs) ->
    acme_client_issuance:s11_certificate(
        internal, {validate_ders, fun() -> [DER] end}, validation_data(Key, CAs, make_ref())
    ).

validation_data(Key, CAs, Ref) ->
    #{
        cert_key => fun() -> Key end,
        acc_key => fun() -> Key end,
        ca_certs => CAs,
        caller_pid => self(),
        caller_ref => Ref
    }.

certificate(Type) ->
    certificate(Type, "localhost").

certificate(Type, Hostname) ->
    Key = acme_client_lib:generate_key(Type),
    SAN = #'Extension'{extnID = ?'id-ce-subjectAltName', extnValue = [{dNSName, Hostname}]},
    Config = public_key:pkix_test_data(#{
        root => [{digest, sha256}], peer => [{key, Key}, {digest, sha256}, {extensions, [SAN]}]
    }),
    {proplists:get_value(cert, Config), Key, proplists:get_value(cacerts, Config)}.

with_https(Cert, Key, Fun) ->
    with_https_response(Cert, Key, fun(_) -> json_response(<<"{}">>) end, Fun).

json_response(Body) ->
    iolist_to_binary([
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ",
        integer_to_list(iolist_size(Body)),
        "\r\nConnection: close\r\n\r\n",
        Body
    ]).

with_https_response(Cert, Key, Response, Fun) ->
    {ok, Listen} = ssl:listen(0, [
        binary,
        {active, false},
        {cert, Cert},
        {key, {element(1, Key), public_key:der_encode(element(1, Key), Key)}},
        {reuseaddr, true}
    ]),
    {ok, {_, Port}} = ssl:sockname(Listen),
    URL = "https://localhost:" ++ integer_to_list(Port) ++ "/dir",
    Pid = spawn_link(fun() -> accept_https(Listen, Response(URL)) end),
    try
        Fun(URL)
    after
        ssl:close(Listen),
        unlink(Pid),
        exit(Pid, shutdown)
    end.

accept_https(Listen, Response) ->
    case ssl:transport_accept(Listen) of
        {ok, Socket} ->
            case ssl:handshake(Socket, 5000) of
                {ok, TLS} ->
                    {ok, _} = ssl:recv(TLS, 0, 5000),
                    ok = ssl:send(TLS, Response),
                    ssl:close(TLS);
                {error, _} ->
                    ssl:close(Socket)
            end,
            accept_https(Listen, Response);
        {error, closed} ->
            ok
    end.

request(Method, URL, Opts) ->
    {ok, Ref} =
        case Method of
            get -> acme_client_httpc:get(URL, Opts);
            post -> acme_client_httpc:post(URL, <<"{}">>, Opts)
        end,
    receive
        {http, {Ref, {error, _} = Error}} -> Error;
        {http, {Ref, Response}} -> {ok, Response}
    after 5000 -> ct:fail(http_timeout)
    end.
