# Configuration

The configuration uses nginx syntax. A directive is a name, its arguments and a
semicolon. A block holds more directives. `#` starts a comment that runs to the
end of the line, and arguments that contain spaces are [quoted](#quoting) with `"`
or `'`.

```nginx
listen 0.0.0.0:8080;            # a simple directive ends with a semicolon

decision {                      # a block holds more directives
    backend jev;
}

site example.com {
    upstream http://app:8080;
}
```

Every error names the file and line, for example
`vigilant-heron.conf:12: "block_threshold" must be between 0 and 1`. The
complete commented sample is
[`examples/vigilant-heron.conf`](https://github.com/coo-quack/vigilant-heron/blob/develop/examples/vigilant-heron.conf).

Each section below lists a directive with its syntax, its default, the contexts
where it is allowed and what it does. A context is the top level, the
`decision` block, a `site` block or a `location` block. A `location` inherits
from its `site`, and a `site` inherits from the top level, unless a level sets
the directive itself.

## Quoting

Quote an argument that contains whitespace, `;`, `{`, `}` or a quote, or that starts
with `#`. `"` and `'` work the same way, and each can hold the other as it is: `"it's"`.
An empty argument is `""`.

Inside quotes, a backslash is special only in these escapes:

| Written | Read as |
|---|---|
| `\"` | `"` |
| `\'` | `'` |
| `\\` | one backslash |
| `\n`, `\t`, `\r` | a newline, a tab, a carriage return |

Any other backslash stays as written, so `\.`, `\d` and `\s` in a regular expression
need no second backslash: `"^/v\d{1,2}/.*\.php$"`. To match a backslash itself, a regular
expression needs `\\`, which is written `\\\\` inside quotes.

Outside quotes, a backslash is an ordinary character, so it does not escape a quote.

## Units

- **Times** take `ms`, `s`, `m` or `h`. A bare number is seconds, as in nginx.
  `0` is accepted only where a zero time is documented.
- **Sizes** take `k`, `m` or `g`. A bare number is bytes.
- **Booleans** are `on` and `off`.

## Top level

These directives are written outside any block.

### `listen`

- **Syntax:** `listen <address>;`
- **Default:** none, required.
- **Context:** top level.

Socket address that the router binds, such as `0.0.0.0:8080`.

### `pid`

- **Syntax:** `pid <path>;`
- **Default:** `/run/vigilant-heron.pid`.
- **Context:** top level.

File where the router writes its process id once it is listening, and removes
when it exits. `vigilant-heron -s reload|reopen|stop|quit` reads the id from this
file. The write replaces any file already there, through a temporary file in the
same directory. If the file cannot be written, the router logs a warning and keeps
running, and `-s` then reports the missing file. Read at startup only: a reload
does not move the file. The `-s` command reads the same path from the file it is
given, so change it in the file before restarting. Put the pid file in a directory that only the router's user can write: the commands refuse a pid file that another user owns inside a shared directory such as `/tmp`.

The default directory must be writable by the user that runs the router. The
Docker image runs as `nonroot`, which cannot write to `/run`, so set a path in
`/tmp` in the configuration mounted into the image:

```nginx
pid /tmp/vigilant-heron.pid;
```

### `worker_threads`

- **Syntax:** `worker_threads <number>;`
- **Default:** one per CPU core.
- **Context:** top level.

Runtime worker threads that run the proxy. At least 1 when set. Read at startup only.

### `worker_shutdown_timeout`

- **Syntax:** `worker_shutdown_timeout <time>;`
- **Default:** none (wait until every connection has closed).
- **Context:** top level.

On `SIGINT`, `SIGTERM` (`-s stop`) or `SIGQUIT` (`-s quit`) the router stops accepting connections and waits for
requests in flight, open WebSocket tunnels and lingering closes to finish. When
this time is set and expires, every remaining connection and tunnel is closed and
the process exits, as nginx's directive of the same name does. Without it a
WebSocket client that never disconnects keeps the router from exiting, so set it
when `proxy_websocket` is on. Read at startup only.

### `max_connections`

- **Syntax:** `max_connections <number>;`
- **Default:** `1024`.
- **Context:** top level.

Most client connections served at the same time. At least 1. Read at startup only.

### `default_status`

- **Syntax:** `default_status <code>;`
- **Default:** `421`.
- **Context:** top level.

Status for a request whose `Host` matches no site. Must be a 4xx or 5xx code.

### `request_id_header`

- **Syntax:** `request_id_header <name>;`
- **Default:** none.
- **Context:** top level.

Request header whose value is logged as `$request_id`. The header is removed from the request that the decision backend receives, so the client's id does not reach the backend.

The router uses the header's value as the id when the header is present and usable. A value is unusable when it is empty, longer than 64 bytes, or contains any byte outside visible ASCII (0x21 to 0x7E): a space, a tab, a control character, DEL, or any non-ASCII byte. When the header is missing or unusable, the router makes a 16-character id for the request instead, such as `3f9a0c17b2d4e8a1`. That id is logged in the same way.

Each response that the router writes itself, after it has read the request, carries the id in an `X-Request-ID` header, so a client can quote it. A forwarded upstream response does not get the header.

Name a header that the proxy in front of the router sets or overwrites. Otherwise a client can choose its own id.

### `real_ip_from`

- **Syntax:** `real_ip_from <address|CIDR> ...;`
- **Default:** none. Without a trusted peer, the client is the TCP peer.
- **Context:** top level.

Peers whose real-IP header is believed. Repeatable.

### `real_ip_header`

- **Syntax:** `real_ip_header <name>;`
- **Default:** `X-Real-IP`.
- **Context:** top level.

Header that holds the client address when the peer is in `real_ip_from`. When the
header comes in several lines, all of them are read in the order received and
joined with commas, as nginx does. A proxy that appends its own line is therefore
seen last. If any line is not valid text, the header is ignored and the peer is
the client.

### `real_ip_recursive`

- **Syntax:** `real_ip_recursive on | off;`
- **Default:** `off`.
- **Context:** top level.

With `on`, the header is read from the right, skipping trusted hops, as nginx does.

### `decision`

- **Syntax:** `decision { ... }`
- **Default:** none, required.
- **Context:** top level, once.

The decision backend. Its directives are listed in [Decision block](#decision-block).

### `client_header_timeout`

- **Syntax:** `client_header_timeout <time>;`
- **Default:** `60s`.
- **Context:** top level.

Time to receive a whole request header, counted from its first byte.

### `keepalive_timeout`

- **Syntax:** `keepalive_timeout <time>;`
- **Default:** `75s`.
- **Context:** top level.

Idle time between two requests on one connection. `0` disables keep-alive.

### `keepalive_requests`

- **Syntax:** `keepalive_requests <number>;`
- **Default:** `1000`.
- **Context:** top level.

Requests served on one connection. The last one is answered with `Connection: close`.

### `send_timeout`

- **Syntax:** `send_timeout <time>;`
- **Default:** `60s`.
- **Context:** top level.

Longest wait between two writes to the client.

### `large_client_header_buffers`

- **Syntax:** `large_client_header_buffers <count> <size>;`
- **Default:** `4 8k`.
- **Context:** top level.

The request line may be up to `size` long (414 otherwise), each header field up to `size` (400), and the header section up to `count` times `size`.

### `lingering_close`

- **Syntax:** `lingering_close on | always | off;`
- **Default:** `on`.
- **Context:** top level.

When a connection lingers after a response. `on` lingers only when request data was left unread, `always` after every response to a request, and `off` never.

### `lingering_time`

- **Syntax:** `lingering_time <time>;`
- **Default:** `30s`.
- **Context:** top level.

Longest total time of one lingering close.

### `lingering_timeout`

- **Syntax:** `lingering_timeout <time>;`
- **Default:** `5s`.
- **Context:** top level.

Longest silence, with no data from the client, that one lingering close waits for.

### `client_body_timeout`

- **Syntax:** `client_body_timeout <time>;`
- **Default:** `60s`.
- **Context:** top level, site.

Time between two successive reads of the request body from the client. Expiry gives 408.

### `client_max_body_size`

- **Syntax:** `client_max_body_size <size>;`
- **Default:** `1m`.
- **Context:** top level, site.

Largest request body. `0` removes the limit. A larger body gets 413, before it is read when `Content-Length` shows the size.

### `proxy_connect_timeout`

- **Syntax:** `proxy_connect_timeout <time>;`
- **Default:** `60s`.
- **Context:** top level, site.

Time to connect to the upstream. Expiry gives 504.

### `proxy_read_timeout`

- **Syntax:** `proxy_read_timeout <time>;`
- **Default:** `60s`.
- **Context:** top level, site.

Wait for the response head, and between two successive reads of the response. Expiry gives 504 before the head, and closes the connection after it.

### `proxy_send_timeout`

- **Syntax:** `proxy_send_timeout <time>;`
- **Default:** `60s`.
- **Context:** top level, site.

Longest wait between two writes to the upstream. Expiry gives 504 before the response head.

### `max_body`

- **Syntax:** none. Removed.
- **Context:** top level, `decision`.

The parser rejects `max_body` and names its replacement, `client_max_body_size`, which is set at the top level. The decision default was 10m as `max_body`, so uploads of 1 to 10 MB need `client_max_body_size 10m;`.

### `allow` and `deny`

- **Syntax:** `allow <address|CIDR|all>;` and `deny <address|CIDR|all>;`
- **Default:** none. Every client is allowed.
- **Context:** top level, site.

Access list by client address. The entries are checked in order, and the first entry that covers the client decides. A denied client gets 403 before the body is read. On a site in [shadow mode](/how-it-works#shadow-mode), a denied client is forwarded and the denial is recorded as `would_have=block`, as for every other check. A site that has any `allow` or `deny` line replaces the top-level list. See [Rules](/rules#access-list).

### `blocklist`

- **Syntax:** `blocklist <name> <file> [min_score=<n>] [mode=enforce|shadow];`
- **Default:** none. `mode` is `enforce` when it is not given.
- **Context:** top level.

A file of client addresses and networks to refuse, checked after the access list. The directive may repeat with a different name. `mode=enforce` refuses a listed client with 403, and `mode=shadow` only writes the name of the list to the log. `min_score` leaves out entries with a lower score. A name has 1 to 64 letters, digits, `-`, `_` or `.`. The file is read when the configuration loads and may hold up to 16 MiB. A relative path is relative to the file that holds the directive. A file that cannot be used is a configuration error. See [Rules](/rules#blocklists).

### `proxy_set_header`

- **Syntax:** `proxy_set_header <name> <value>;`
- **Default:** none. The defaults are `Host` kept and `X-Forwarded-For` appended.
- **Context:** top level, site, location.

Sets a header sent to the upstream. An empty value removes the header. A level with any `proxy_set_header` replaces the list it inherits. Variables are listed in [Logging](/logging#variables).

### `block_status`

- **Syntax:** `block_status <code>;`
- **Default:** `403`.
- **Context:** top level, site, location.

Status for a blocked request: any 4xx or 5xx code, or `444`, which closes the connection without a response. A client that the access list or a blocklist refuses still gets 403.

### `block_page`

- **Syntax:** `block_page <file>;`
- **Default:** none. The body is one line of plain text with the request id, such as `Request blocked. Request ID: 3f9a0c17b2d4e8a1`.
- **Context:** top level, site, location.

HTML served for blocked requests, with `Content-Type: text/html; charset=utf-8`. The file is read when the configuration loads and must be at most 64 KiB. A relative path is relative to the file that holds the directive.

### `builtin_rules`

- **Syntax:** `builtin_rules on | off;`
- **Default:** `on`.
- **Context:** top level, site.

Turns the built-in rules on or off. A site setting replaces the top-level one. See [Built-in rules](/builtin-rules).

### `disable_rule`

- **Syntax:** `disable_rule <id> ...;`
- **Default:** none.
- **Context:** top level, site.

Turns off built-in rules by id. Repeatable. The top-level list is extended by a site's own list. An unknown id is a configuration error.

A site's `disable_rule` turns off a rule that the top level enabled with `enable_rule`. The order between the two is described under `enable_rule`.

### `enable_rule`

- **Syntax:** `enable_rule <id> ...;`
- **Default:** none.
- **Context:** top level, site.

Turns on built-in rules by id that are off by default (a rule with `default off;` in `builtin.conf`). Repeatable. An unknown id is a configuration error. Enabling a rule that is on by default is allowed and does nothing. The shipped rules that are off are the [opt-in CVE rules](/builtin-rules#opt-in-rules).

For each rule id, the nearest level that names the id decides, in this order:

1. the site's `disable_rule`, then the site's `enable_rule`;
2. the top-level `disable_rule`, then the top-level `enable_rule`.

Inside one level, `disable_rule` wins over `enable_rule`. A rule that no list names runs when `builtin_rules` is on at the site and the rule is on by default. So a rule that the site enables runs even when `builtin_rules off;` applies to the site, and a site's `enable_rule` overrides a top-level `disable_rule` for the same id.

```nginx
enable_rule vh-cve-2026-9103;   # top level: every site runs it

site langflow.example.com {
    upstream http://langflow:7860;
    enable_rule vh-cve-2026-8481;   # this site only, in addition to the top level
}
```

### `rule`

- **Syntax:** `rule <id> { ... }`
- **Default:** none.
- **Context:** top level, site.

A block rule or skip rule. Its conditions and its `site` directive are described in [Rules](/rules).

### `site`

- **Syntax:** `site <host> ... { ... }`
- **Default:** none. At least one site is required.
- **Context:** top level.

A virtual host. It is chosen by the request's `Host`. Its directives are listed in [Site block](#site-block). Host forms are described in [Rules](/rules).

### `error_log`

- **Syntax:** `error_log <stderr|stdout|file> [error|warn|info|debug];`
- **Default:** `stderr info`.
- **Context:** top level.

Destination and level of operational messages. A `SIGHUP` reload applies a new destination and level; if the new destination cannot be opened, the reload fails and the old configuration, error log included, stays. `SIGUSR1` reopens the file. Syslog is not available for the error log.

### `access_log`

- **Syntax:** `access_log <destination> [format];` or `access_log off;`
- **Default:** `access_log stdout json;` when none is given.
- **Context:** top level, site. Repeatable.

Access log destination: `stdout`, `stderr`, a file, or `syslog:server=HOST:PORT[,tag=TAG]` (UDP, RFC 3164). The format is `json`, `main`, or a name from `log_format`. `access_log off;` disables logging and cannot be combined with other `access_log` lines. See [Logging](/logging).

### `log_format`

- **Syntax:** `log_format <name> [escape=default|json] "<template>";`
- **Default:** none. The built-in formats are `json` and `main`.
- **Context:** top level.

Defines a named log format from [variables](/logging#variables). `escape=default` is the default.

### `include`

- **Syntax:** `include <path-or-glob>;`
- **Default:** none.
- **Context:** top level.

Reads other files in place. A relative path is relative to the directory of the file that holds the `include`. A glob may match nothing. Includes may nest up to eight levels, and a cycle is an error.

### `limit_req_zone`

- **Syntax:** `limit_req_zone <key> zone=<name>:<size> rate=<N>r/s|r/m;`
- **Default:** none.
- **Context:** top level only.

A leaky bucket per key. `rate` is the drain rate. The key is built from variables known before the body is read: `$client_ip`, `$remote_addr`, `$site`, `$host`, `$method`, `$path` and `$http_<name>`. Credential headers are refused. A zone of `<size>` holds `size / 128` states.

### `limit_conn_zone`

- **Syntax:** `limit_conn_zone <key> zone=<name>:<size>;`
- **Default:** none.
- **Context:** top level only.

Counts requests in progress per key. A zone of `<size>` holds `size / 64` states. Key rules are the same as for `limit_req_zone`. See [Limits](/limits).

### `limit_req`

- **Syntax:** `limit_req zone=<name> [burst=<n>] [nodelay | delay=<n>];`
- **Default:** none. Limits are not applied.
- **Context:** top level, site, location. Repeatable.

Applies a request-rate zone. See [Limits](/limits#directives).

### `limit_conn`

- **Syntax:** `limit_conn <zone> <number>;`
- **Default:** none.
- **Context:** top level, site, location. Repeatable.

Allows at most `number` requests in progress per key. See [Limits](/limits#directives).

### `limit_req_status`

- **Syntax:** `limit_req_status <code>;`
- **Default:** `503`.
- **Context:** top level, site, location.

Status of a request refused by `limit_req`. A 4xx or 5xx code.

### `limit_conn_status`

- **Syntax:** `limit_conn_status <code>;`
- **Default:** `503`.
- **Context:** top level, site, location.

Status of a request refused by `limit_conn`. A 4xx or 5xx code.

### `limit_req_dry_run`

- **Syntax:** `limit_req_dry_run on | off;`
- **Default:** `off`.
- **Context:** top level, site, location.

With `on`, `limit_req` only counts. Nothing is rejected or delayed.

### `limit_conn_dry_run`

- **Syntax:** `limit_conn_dry_run on | off;`
- **Default:** `off`.
- **Context:** top level, site, location.

With `on`, `limit_conn` only counts. Nothing is rejected.

### `limit_req_log_level`

- **Syntax:** `limit_req_log_level info | notice | warn | error;`
- **Default:** `error`.
- **Context:** top level, site, location.

Severity of a `limit_req` event in the error log. The router's error log has no notice level, so `notice` is written at info.

### `limit_conn_log_level`

- **Syntax:** `limit_conn_log_level info | notice | warn | error;`
- **Default:** `error`.
- **Context:** top level, site, location.

Severity of a `limit_conn` event in the error log. `notice` is written at info.

## Decision block

The `decision` block selects and configures the backend. It is required.

### `backend`

- **Syntax:** `backend jev | clef | strands | http;`
- **Default:** `jev`.
- **Context:** decision.

The protocol. `jev` calls TypeSafe Jev, `clef` calls Cloudflare Clef on Workers AI, `strands` calls a self-hosted Strands Decider server (see [Decision backends](/decision-backends#strands-decider-self-hosted)), and `http` posts the JSON protocol described in [Decision backends](/decision-backends#http-protocol).

### `url`

- **Syntax:** `url <http or https URI>;`
- **Default:** `https://api.typesafe.ai/v1/systemone` with `jev`. Required with `clef`, `strands` and `http`.
- **Context:** decision.

Absolute URI of the backend.

### `model`

- **Syntax:** `model <name>;`
- **Default:** `jev-latest` with `jev`, `strands-decider` with `strands`. Required with `clef`.
- **Context:** decision.

With `clef`, `clef-flash` or `clef`. With `jev` and `strands`, a model identifier of 1 to 100 characters from `A-Za-z0-9._-`. Not valid with `http`.

### `api_token_env`

- **Syntax:** `api_token_env <variable name>;`
- **Default:** `TYPESAFE_API_KEY` with `jev`. Required with `clef`. Optional with `strands`: when omitted, no `Authorization` header is sent.
- **Context:** decision.

Name of the environment variable that holds the bearer token. The token itself is never written in the file. The process fails to start when the variable is unset or blank. Not valid with `http`.

### `timeout`

- **Syntax:** `timeout <time>;`
- **Default:** `2000ms`.
- **Context:** decision.

Time allowed for one decision, including any wait for a slot. Must be greater than 0.

The timeout is a ceiling. A backend that answers at once is judged at once, not after the timeout. A visitor can wait up to `timeout` for a request that goes to the model, and a call that is still waiting when the timeout ends it becomes a decision error, so `on_decision_error` decides that request.

A longer timeout has a cost. Each call holds one of the `max_concurrency` slots until it is answered or the timeout ends it. With a slow backend, fewer new calls get a slot. A call also uses up its client's `max_concurrency_per_client` share while it waits, so a second request from that client gets 429 by default (`on_client_busy`).

A fast backend can use a shorter value, so its visitors wait less and its slots free up sooner. The default of 2000 ms is the value that gave no timeouts for Clef-flash in a shadow trial. The figures below were measured from a server in Tokyo:

- Clef-flash, 864 calls in a shadow trial with `timeout 2000ms`: p99 1,780 ms, maximum 1,985 ms, no timeouts. With `timeout 1000ms`, 84 calls timed out in 25.7 hours.
- Jev (`jev-latest`), 300 calls: p50 133 ms, p99 185 ms, maximum 307 ms.

Measure the slowest answers of your own backend from your server before you shorten the value.

### `queue_timeout`

- **Syntax:** `queue_timeout <time>;`
- **Default:** `0`, no queueing.
- **Context:** decision.

Longest wait for a free concurrency slot. A request that finds no slot in that time is `backend_busy`. Must not exceed `timeout`.

### `max_concurrency`

- **Syntax:** `max_concurrency <number>;`
- **Default:** `64`.
- **Context:** decision.

Most backend calls in flight at the same time. At least 1.

A call holds its slot while it waits for the backend, and the [`timeout`](#timeout) ends that wait. So with a backend that does not answer, at most about `max_concurrency / timeout` new calls start per second. With the defaults, 64 slots and a 2000 ms timeout give about 32 new calls per second.

A request that finds no free slot is decided by [`on_rate_limit`](#on-rate-limit). By default it is allowed, so it is forwarded without a model verdict. With `block` it is refused instead. A few slow clients can fill the slots, so with `block` their calls refuse requests from other clients too, not only their own.

### `max_concurrency_per_client`

- **Syntax:** `max_concurrency_per_client <number>;`
- **Default:** `8`, or `max_concurrency` when that is smaller.
- **Context:** decision.

Most backend calls in flight for one client address, keyed by the client address that the realip settings choose. A request from a client that already holds its share is not queued. It is refused for that client alone (`decision_error=client_busy`), and the site's `on_client_busy` decides what happens to it: by default it gets 429, so other clients keep getting the model. It must be at least 1 and at most `max_concurrency`. This limits a denial-of-service (DoS) attack from one address, but not one from many addresses.

Behind a shared address, such as an office or school NAT, or a proxy whose real client address is not set up with `real_ip_from`, many legitimate users look like one client. If they hit the 429, raise this value, or set `on_client_busy allow` so that the excess skips the model (rules still apply). See [How it works](/how-it-works#failure-behavior).

### `inspect_body`

- **Syntax:** `inspect_body <size>;`
- **Default:** `8k`.
- **Context:** decision.

Bytes of the request body sent to the backend. The rest of the body is streamed to the upstream after the decision and is not buffered.

With [`decode_form_body`](#decode-form-body) `on`, the limit applies to the decoded text of a form body, and the router reads such a body up to three times `inspect_body` so that the decoded text can fill it. Body rules still see only the first `inspect_body` bytes.

### `max_body`

- **Syntax:** none. Removed.
- **Context:** decision.

Rejected with an error that names `client_max_body_size`, which is set at the top level. See [Top level](#max-body).

### `redact_header`

- **Syntax:** `redact_header <name> ...;`
- **Default:** none. `cookie`, `authorization`, `proxy-authorization`, `x-api-key` and `x-auth-token` are always removed. So is any header with a credential-like name (such as `x-csrf-token`, `x-hub-signature-256` or `x-functions-key`). See [How it works](/how-it-works) for the full rule.
- **Context:** decision.

Extra header names removed before the event is sent to the backend. Repeatable. Each name is compared case-insensitively with the whole header name. Use this for a header the default rules keep but that your site treats as secret. They cannot be logged either.

### `redact_field`

- **Syntax:** `redact_field <name> ...;`
- **Default:** none. Field names with password-, token-, signature-, card-number-like or other sensitive parts and words are redacted already (see [How it works](/how-it-works)).
- **Context:** decision.

Extra field names whose values are replaced by `[REDACTED]` before the event is sent to the backend. This applies to form, JSON, multipart and XML bodies, and to the query string. A name matches a whole field name, compared case-insensitively: `ticket_ref` redacts `Ticket_Ref` but not `my_ticket_ref`. For a multipart part, the name is the `name` in its `Content-Disposition`. For an XML element, it is the local name without the prefix, so `ticket_ref` also redacts `<ns:ticket_ref>`. Repeatable.

### `redact_file_parts`

- **Syntax:** `redact_file_parts on | off;`
- **Default:** `on`.
- **Context:** decision.

Whether the content of a file part in a `multipart/form-data` body is replaced by `[REDACTED]` before the event is sent to the backend. A file part is a part whose `Content-Disposition` has a `filename` or `filename*` parameter. Its part headers, with the field name, the file name and the content type, are always sent, so the model still sees the file name and the content type, for example a `.php` file sent as `image/jpeg`. With `off`, the content is sent like any other part, up to `inspect_body`. A file part whose field name is sensitive or named in `redact_field` is redacted either way.

### `decode_form_body`

- **Syntax:** `decode_form_body on | off;`
- **Default:** `off`.
- **Context:** decision.

Whether a form body (`application/x-www-form-urlencoded`) is percent-decoded before the event is sent to the backend. A Japanese character takes 3 bytes in UTF-8 and 9 bytes once it is percent-encoded, so encoded Japanese text is about three times as long, and the model reads each escape as several tokens. With `inspect_body` at 8k, the model reads about 900 characters of an encoded post (8000 / 9) and about 2,700 characters of a decoded one (8000 / 3), and with `off` it sees nothing of what follows. With `on`, the text is decoded first, so the same `inspect_body` shows more of it. Other bodies and the query string are not changed.

Sensitive fields are redacted first, by their decoded names, and then each name and value is decoded: `+` becomes a space, and `%XX` becomes the character it stands for. These stay as they were written, so that decoding does not change how the form is split, and a character a reader cannot see stays visible as its escape:

- The characters `&`, `;`, `=`, `%` and `+`. A decoded `%26` would split a field, and a decoded `%25` or `%2B` could be read as another escape.
- Control characters, except TAB, line feed and carriage return.
- Characters that a reader does not see: the characters that Unicode marks as ignorable by default (`Default_Ignorable_Code_Point`, such as U+200B, U+FEFF, U+202E and the Hangul filler U+3164), the line and paragraph separators (U+2028 and U+2029), and the interlinear annotation marks (U+FFF9 to U+FFFB).
- Bytes that are not valid UTF-8. A run of escapes is read together, so `%E3%81%82%E3` becomes the character あ followed by the escape `%E3`.
- A `%` that is not followed by two hex digits, and a hex digit that would join such a `%` into a new escape.

The limit `inspect_body` then applies to the decoded text, and `body_truncated` is set when the text was cut or the body goes on past what was read. A form body is read up to three times `inspect_body`, because a three-byte escape decodes to as little as one byte. The rules still see only the first `inspect_body` bytes, as they do with `off`, and the upstream receives the body exactly as the client sent it.

The model's scores can change when the text it reads changes. Run the new setting in [shadow mode](/how-it-works#shadow-mode), or on the labelled sets with `eval/run.py --decode-form-body`, before you enforce it. [Evaluation](/evaluation#decoded-form-bodies) shows what it changed on the labelled sets.

## Site block

A `site` names the hosts it serves after the keyword. It is required to have at
least one host and one `upstream`.

Host names can be exact (`example.com`), a leading wildcard (`*.example.com`), a
trailing wildcard (`example.*`), `.example.com` (the name and its subdomains) or a
regular expression, quoted, such as `"~^(www\.)?example\.(com|jp)$"`. A name may
belong to one site only.

### `upstream`

- **Syntax:** `upstream <http URI>;`
- **Default:** none, required.
- **Context:** site.

Absolute `http://` URI that receives the allowed requests.

### `mode`

- **Syntax:** `mode enforce | shadow;`
- **Default:** `enforce`.
- **Context:** site.

`enforce` applies the verdict. `shadow` forwards every request and records what would have happened. See [How it works](/how-it-works#shadow-mode).

### `action`

- **Syntax:** `action block;` or `action redirect <url>;`
- **Default:** `block`.
- **Context:** site.

What a blocked request gets: the `block_status` response, or a 302 to the given location.

### `block_threshold`

- **Syntax:** `block_threshold <number>;`
- **Default:** `0.87`.
- **Context:** site.

Attack score, from 0 to 1, at or above which a request is blocked.

### `instruction_threshold`

- **Syntax:** `instruction_threshold <number>;`
- **Default:** `0.8`.
- **Context:** site.

AI-instruction score, from 0 to 1, at or above which a request is blocked.

### `on_client_busy`

- **Syntax:** `on_client_busy allow | block;`
- **Default:** `block`.
- **Context:** site.

What happens when a client already holds its `max_concurrency_per_client` share of backend calls (`decision_error=client_busy`). The default `block` answers 429 with an empty body and does not call the backend. `allow` forwards the request without the model, and rules still apply. The setting is separate from `on_rate_limit`, so changing that does not change this. Earlier versions let such a request through, because it followed `on_rate_limit`, which defaults to `allow`. See [the changelog](/changelog).

### `on_rate_limit`

- **Syntax:** `on_rate_limit allow | block;`
- **Default:** `allow`.
- **Context:** site.

What happens when the backend answers HTTP 429, or when no slot is free within `queue_timeout` (`backend_busy`). A client over its `max_concurrency_per_client` share is governed by `on_client_busy` instead. Rules are not affected. A denial-of-service (DoS) attack against the backend can use this to make requests skip the model, so a site that prefers safety over availability should set `block`, and limit each client with `limit_req` and `limit_conn`. See [How it works](/how-it-works#failure-behavior).

### `on_decision_error`

- **Syntax:** `on_decision_error allow | block;`
- **Default:** `allow`.
- **Context:** site.

What happens when the backend fails in any other way: a timeout, a connection error, a non-2xx status or an unusable answer. The default allows; a site that prefers blocking while the backend is down sets `block`.

### `deny_path`

- **Syntax:** `deny_path <prefix> ...;`
- **Default:** none.
- **Context:** site.

Path prefixes that are always blocked without calling the backend. A prefix matches when it starts any [reading of the path](/how-it-works#path-readings), lowercased, so `/wp-config.php` also covers `/wp-config.php.bak`, and `/manager` also covers `/;/manager/html` and `/x/..;/manager/html`. Repeatable.

### `fail_closed_path`

- **Syntax:** `fail_closed_path <prefix> ...;`
- **Default:** none.
- **Context:** site.

Path prefixes that are blocked whenever the decision fails, whatever `on_rate_limit` and `on_decision_error` say. They match the path readings in the same way as `deny_path`, and a matching path is never a static skip.

### `static_extensions`

- **Syntax:** `static_extensions <extension> ...;`
- **Default:** `css js png jpg jpeg gif svg webp ico woff woff2 ttf map`.
- **Context:** site.

File extensions of plain GET or HEAD requests with no query (or only [`static_query_params`](#static-query-params) or, when [`static_query_token`](#static-query-token) `on` is set, only one bare token) and no body that skip the backend. When given, the list replaces the defaults. Repeatable. An empty list (`static_extensions;`) turns the static skip off for the site.

A static-looking path is inspected, and goes to the backend, when any of these holds:

- the request is not a GET or HEAD, has a body, or has a query other than the ones above;
- the last segment does not end in one of these extensions;
- the raw path has `;`, `\`, `%2F`, `%5C` or `%3B`, in any letter case, so `/x;.css` is inspected;
- the raw path has `?`, `#` or a NUL, written as `%3F`, `%23` or `%00`, in any letter case, so `/x.php%3Fa.js` and `/x.php%00.js` are inspected;
- the raw path has `%25`, which is an encoded `%`, so the path may be encoded more than once; this covers `/x.php%253Fa.js` and `/x.php%25253Fa.js`. It also has `%u`, `%c0` or `%c1`, escapes that some decoders accept, such as `/a%u002fb.css` and `/a%c0%afb.css`;
- a dot-separated part of any segment after the segment's name is a script extension (`php`, `php3`, `php4`, `php5`, `php7`, `php8`, `phar`, `phps`, `pht`, `phtml`, `shtml`, `shtm`, `jsp`, `jspx`, `asp`, `aspx`, `ashx`, `asmx`, `axd`, `cgi`, `cfm`, `cfc`, `pl`, `py`, `rb`), so `/index.php/x.css`, `/x.php.js` and `/x.phar/a.js` are inspected;
- a [`static_location`](#static-location) prefix is set and a [path reading](/how-it-works#path-readings) is not under one of them;
- a [`fail_closed_path`](#fail-closed-path) matches a path reading.

### `static_location`

- **Syntax:** `static_location <prefix> ...;`
- **Default:** none. The static skip applies under any path.
- **Context:** site.

Path prefixes under which the static skip (`static_extensions`) may apply. Every path reading must start with one of them, so `/static/..;/img/a.css` is inspected. Compared lowercased. Repeatable; each prefix must start with `/`. Set it when the static files live in known directories, so that a static extension elsewhere is always inspected.

### `static_query_params`

- **Syntax:** `static_query_params <name> ...;`
- **Default:** none. A static asset request with any query is inspected.
- **Context:** site.

Query parameters that a static asset request may carry and still skip the backend, such as the `ver` that WordPress adds to every stylesheet and script (`/style.css?ver=6.8.3`). The query must be made only of these parameters, each written as `name=value` with a value of 1 to 64 ASCII letters, digits, `.`, `_` or `-`. The value is checked as received, so an escape (`%`), a `+`, an empty value, an empty query or any other parameter sends the request to the backend. Names are compared as written, with their case. The other conditions of the static skip still apply, and block rules run before it. Repeatable; each name is 1 to 64 letters, digits, `_` or `-`.

A page view loads many such assets at once. Without this directive each of them goes to the backend, which costs a call each and can exceed `max_concurrency_per_client` for an ordinary visitor.

```nginx
site example.com {
    upstream http://127.0.0.1:8081;
    static_query_params ver;    # WordPress: /wp-includes/js/jquery/jquery.min.js?ver=3.7.1
}
```

### `static_query_token`

- **Syntax:** `static_query_token on | off;`
- **Default:** `off`.
- **Context:** site.

With `on`, a static asset request whose whole query is one bare token, a value with no `=` or `&`, can skip the backend. The token must be 1 to 64 ASCII letters, digits, `.`, `_` or `-`, and it is checked as received, so an escape (`%`), a `+` or an empty query sends the request to the backend. The other conditions of the static skip still apply, and block rules run before it. A query of `name=value` pairs is handled by [`static_query_params`](#static-query-params) instead.

WordPress's TinyMCE editor requests its files with a query such as `?wp-mce-49110-20250317`.

```nginx
site example.com {
    upstream http://127.0.0.1:8081;
    static_query_token on;    # WordPress: /wp-includes/js/tinymce/wp-tinymce.js?wp-mce-49110-20250317
}
```

### `debug_headers`

- **Syntax:** `debug_headers on | off;`
- **Default:** `off`.
- **Context:** site.

With `on`, responses carry `x-vigilant-heron` with `action`, `reason` and `would_have`.

### `proxy_websocket`

- **Syntax:** `proxy_websocket on | off;`
- **Default:** `off`.
- **Context:** site, location.

Tunnels HTTP/1.1 `Upgrade` requests after the handshake has been screened. Frames are not inspected. Only the handshake is judged. The upgrade headers are forwarded only when this is `on`.

### `default_server`

- **Syntax:** `default_server;`
- **Default:** none.
- **Context:** site.

This site takes the requests whose `Host` matches no site. At most one site may have it. It takes no arguments.

### `location`

- **Syntax:** `location [=|~|~*|^~] <path> { ... }`
- **Default:** none.
- **Context:** site.

Limits and block settings for one path. The matching rules are in [Limits](/limits#location-blocks). Inside a location only the limit directives, `block_status`, `block_page`, `proxy_websocket` and `proxy_set_header` are allowed.

### `client_body_timeout`, `client_max_body_size`, `proxy_connect_timeout`, `proxy_read_timeout`, `proxy_send_timeout`

These are the top-level timers described above. A site can override them. Their
syntax and defaults are the same, and see [Timeouts and limits](/timeouts) for the
table of what each one bounds.

### `block_status`, `block_page`, `allow`, `deny`, `builtin_rules`, `disable_rule`, `enable_rule`, `rule`, `access_log`, `proxy_set_header`

These are the same directives as at the top level. A site setting replaces the
inherited one, as described in each entry above. The `access_log` of a site
replaces the top-level ones.

### `limit_req`, `limit_conn`, `limit_req_status`, `limit_conn_status`, `limit_req_dry_run`, `limit_conn_dry_run`, `limit_req_log_level`, `limit_conn_log_level`

Limit directives may be written in a site as well as at the top level. They
inherit as described in [Limits](/limits#inheritance).

### Top-level only directives

The parser rejects the following inside a site, with the message that names the
level. They apply before the `Host` selects a site.

- `client_header_timeout`, `keepalive_timeout`, `keepalive_requests`,
  `send_timeout`, `large_client_header_buffers`, `lingering_close`,
  `lingering_time` and `lingering_timeout`.
- `limit_req_zone` and `limit_conn_zone`. Zones are shared by every site.

## Location block

A `location` may contain only the directives below. Any other directive is an
error at its line.

- `limit_req`, `limit_conn`, `limit_req_status`, `limit_conn_status`,
  `limit_req_dry_run`, `limit_conn_dry_run`, `limit_req_log_level` and
  `limit_conn_log_level`.
- `block_status` and `block_page`.
- `proxy_websocket` and `proxy_set_header`.

## Reload and log reopen

- **`SIGHUP`** reloads the configuration, as `nginx -s reload` does. The whole file
  with its includes is read and validated again. A valid file replaces the
  configuration for every request that starts after the reload. An invalid file
  is logged at error level with its file and line, and the previous configuration
  keeps serving. The files of `block_page` and `blocklist` are read again too. The `error_log` destination and level follow the new file. Zones keep their counts
  when a zone with the same name and size exists in the new file.
- **`SIGUSR1`** reopens the file destinations of the access logs and the error log,
  so logrotate can move them away without a reload.
- **`SIGTERM`** and **`SIGQUIT`** stop the router gracefully, as `-s stop` and
  `-s quit` send them. Both wait for requests in flight, as described for
  `worker_shutdown_timeout`. This version has no fast shutdown.

The `-s` command sends these signals to the process named in the `pid` file. See
[Command line](/cli).

These settings take effect at startup only. A reload that changes one of them
logs a warning, and the change applies at the next restart: `listen`,
`pid`, `worker_threads`, `worker_shutdown_timeout`, `max_connections`, and the
connection timers and header limits.

## Checking the configuration

`vigilant-heron -t [--config <path>]` reads the file, its includes, rules, block
pages, blocklists and token variables, validates everything and exits. It never binds the
listen address. `-T` does the same check and then prints the configuration with
every include expanded. The output and exit codes are shown in
[Getting started](/getting-started#check-the-configuration-with-t) and in
[Command line](/cli).

## Migrating from earlier versions

### From `max_body`

The body limit is the top-level `client_max_body_size`, which defaults to 1m. It
was 10m as `decision.max_body`, so uploads between 1 and 10 MB need
`client_max_body_size 10m;`. A `max_body` line is an error that names its
replacement.

### From the TOML configuration

There is no automatic converter. Each `[[sites]]` table becomes a `site` block,
`timeout_ms = 150` becomes `timeout 150ms;`, and `deny_paths = [...]` becomes
`deny_path ...;`. The other keys keep their names unless the tables above say
otherwise.
