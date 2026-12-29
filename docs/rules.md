# Rules

Three deterministic checks run before the decision backend: an access list by
client address, blocklists read from files, and rules that match the request. The
access list and the rules use nginx syntax, and both can be written at the top level or
inside a `site`. A `blocklist` is written at the top level only.

## Write your own rule

Follow these five steps to add a rule. The example blocks a retired admin path.

1. **Write the rule file.** Put the rule in a file under `rules.d/`, such as
   `rules.d/local.conf`, and include it from the top level of the configuration with
   `include rules.d/*.conf;`. The sample file `examples/rules.d/local.conf` has more
   examples. Rule ids must not start with `vh-`, which is reserved for the built-in
   rules.

   ```nginx
   rule local-old-admin {
       description "retired admin path";
       action block;
       site www.example.com;
       path ^~ /old-admin;
   }
   ```

2. **Check the syntax.** Run `vigilant-heron -t -c /etc/vigilant-heron/vigilant-heron.conf`.
   It reports the file and line of any error. It does not show what a rule matches.

3. **Test the rule on sample requests.** Save one request that the rule must block and
   one normal request that it must not block, as raw HTTP files. Then run
   `test-request` on each. The `rules:` line names the rule that matched, and the
   `result:` line gives the action. See [Check a request with test-request](/cli#check-a-request-with-test-request).

   ```console
   $ vigilant-heron -c /etc/vigilant-heron/vigilant-heron.conf test-request old-admin.http
   ```

4. **Reload the running router.** Run `vigilant-heron -s reload`. The router applies the
   new file and keeps its open connections. A file that fails the check keeps the old
   configuration.

5. **Check the access log.** Send a request that the rule should match, and look at its
   log line. `rule_id` is the id of the rule, and `reason` is `rule`. On a shadow site,
   `would_have=block` shows that the request would have been blocked, and the request
   is still forwarded. See [Logging](/logging).

For a new site, it is safer to start the site with `mode shadow;`, check the log for
`would_have=block` on the requests you expect, and switch to `mode enforce;` only after
that. Rules run in both modes.

## Access list

```nginx
allow <address|CIDR|all>;
deny  <address|CIDR|all>;
```

The entries are checked in order, and the first one that covers the client
decides, as in nginx's access module. A client that no entry covers is allowed.
A `site` with any `allow` or `deny` line replaces the top-level list. A site
without one inherits it. The client address is the one chosen by the realip
settings.

A denied client on an `enforce` site gets 403 with reason `access_denied`. The
body is not read and the backend is not called. The site's `action` does not
apply, as in nginx. On a `shadow` site the request is forwarded, and the log
records `would_have=block`. A request whose `Host` matches no site gets `default_status`
(421 by default) with reason `unknown_host`. A client that the top-level access list
denies gets 403 with reason `access_denied` instead.

```nginx
site admin.example.com {
    upstream http://admin:8080;
    allow 203.0.113.0/24;
    deny all;
}
```

## Blocklists

```nginx
blocklist <name> <file> [min_score=<n>] [mode=enforce|shadow];
```

A blocklist is a file of client addresses to refuse: a list that another party
publishes, such as the addresses seen in recent attacks, or one of your own. The router reads the file when the configuration
loads. It never downloads a list itself, so a scheduled job has to fetch the file and
reload the router. See [Keep a blocklist up to date](#keep-a-blocklist-up-to-date).

```nginx
blocklist ipsum /var/lib/vigilant-heron/ipsum.txt min_score=3 mode=shadow;
blocklist own   /etc/vigilant-heron/blocked.txt   mode=enforce;
```

- **`mode=enforce`** (the default) refuses a listed client with 403 and reason
  `blocklist`. The body is not read and the backend is not called. As with the access
  list, the site's `action`, `block_status` and `block_page` do not apply.
- **`mode=shadow`** does not change what happens to the request. The log line gets the
  name of the list, and every later check still runs.

On a site in [shadow mode](/how-it-works#shadow-mode), a client on an `enforce` list is
forwarded, and the log records `would_have=block`. A client on an `enforce` list whose
`Host` matches no site gets 403.

The lists apply to every site. The number of entries hardly changes the time of a
request, because a lookup is a binary search.

### File format

The file has one address or network on each line, IPv4 or IPv6. A whole number may
follow it, separated by spaces or tabs: the score of the entry, such as the number of
sources that report the address. `#` and `;` start a comment.

[IPsum](https://github.com/stamparm/ipsum) can be used as it is published. It is
updated every day, and its score is the number of public lists that hold the address.

`min_score=<n>` keeps only the entries with a score of `<n>` or more. Every line then
needs a score. Without it, all entries are used and the scores are ignored.

The configuration does not load when the file cannot be read, is larger than 16 MiB,
has a line that is not an address or a network, covers every IPv4 or every IPv6 address
with one network (such as `0.0.0.0/0`) or with several, or leaves no entry to block.
After a reload with such a file, the router keeps the previous configuration and the
previous lists. A start with such a file fails, so replace a list only after you have
checked the new one.

### Exempt a client

A client that the access list allows by its address or network is on no blocklist, and
its log line has no list name. Allow your own addresses and those of your monitoring,
in case a list ever holds them:

```nginx
allow 203.0.113.10;
```

The access list in effect decides. A site with `allow` or `deny` lines of its own does
not see the top-level ones, so repeat the exemption there. `allow all` names no client
and exempts nobody.

### Start in shadow mode

A public list can hold an address that your visitors share, such as the exit of a mobile
network or an office, and some lists hold private networks such as `10.0.0.0/8`.
Start with `mode=shadow`, and read the log for some days before you enforce the list:

```console
$ jq -r 'select(.blocklist != "") | [.client_ip, .blocklist, .reason, .path] | @tsv' /var/log/vigilant-heron/access.json
```

Behind nginx or a CDN, set [`real_ip_from`](/configuration#real-ip-from) first. Without
it the router compares the address of the proxy with the lists, not that of the client.

### Keep a blocklist up to date

This script downloads a list, replaces the file only when the configuration still
loads with it, and reloads the router. Save it as `/usr/local/sbin/update-blocklists`.
For another list, add an `update` line, after you have checked the terms of use of the
list.

```sh
#!/bin/sh
set -eu
umask 022
PATH=/usr/local/bin:/usr/bin:/bin
dir=/var/lib/vigilant-heron
conf=/etc/vigilant-heron/vigilant-heron.conf
failed=0

# update <file> <fewest entries expected> <url>
update() {
    list="$dir/$1"
    if ! curl -fsS --proto '=https' --max-time 60 \
        --max-filesize 16777216 -o "$list.new" "$3" ||
        [ "$(grep -c '^[0-9a-fA-F]' "$list.new")" -lt "$2" ]; then
        echo "$1: the download failed or is too short; keeping the old list" >&2
        failed=1
        return
    fi
    if [ -f "$list" ]; then cp -p "$list" "$list.old"; fi
    mv "$list.new" "$list"
    if ! vigilant-heron -t -c "$conf"; then
        echo "$1: the configuration does not load with the new list" >&2
        if [ -f "$list.old" ]; then mv "$list.old" "$list"; fi
        failed=1
    fi
}

mkdir -p "$dir"
update ipsum.txt 10000 https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt
vigilant-heron -s reload -c "$conf"
exit "$failed"
```

Run the script once before you add the `blocklist` lines, because the files must exist
when the configuration loads. The first run needs no list in the configuration. Then run
it once a day, for example with a systemd timer or cron. A public list may refuse
clients that download it more often than it changes.

## Rules

A rule is a block with an id:

```nginx
rule example-login-probe {
    description "login probe with a fixed user agent";
    action block;
    method POST;
    path = /login;
    header user-agent ~* "^probe/";
}
```

The fields of a rule are:

- **`description`**: required text for the log and for the reader.
- **`action`**: `block` or `skip`, required.
- **`site`**: top-level rules only. Names the sites the rule applies to. Each name must be a configured site.
- **`method`**: one or more methods, such as `method GET HEAD;`. Once per rule.
- **`path`**: a prefix, or one of `= <value>`, `^~ <value>`, `~ <regex>` and `~* <regex>`. Once per rule.
- **`query`**: `query <~|~*> <regex>;`. May repeat, and each repetition must match.
- **`header`**: `header <name> <~|~*> <regex>;`. May repeat.
- **`body`**: `body <~|~*> <regex>;`. May repeat.
- **`any`**: `any <~|~*> <regex>;`, which matches the path, the query, every header value or the body prefix. May repeat.
- **`client`**: `client <address|CIDR> ...;`, matched by the realip address. Once per rule.

A rule matches when every condition it lists matches, and it must list at least
one condition.

### Where a rule applies

- A rule at the top level applies to every site, unless it has a `site` directive
  that names the sites it applies to.
- A rule inside a `site` applies to that site only, and cannot have a `site`
  directive.
- Rule ids are unique across all files. An error names both places.
- Ids that start with `vh-` are reserved for the [built-in rules](/builtin-rules).
- A built-in rule written with `default off;` runs only where `enable_rule` names it. The directive is valid only in the built-in rules; a user rule is on as soon as it is written. See [Built-in rules](/builtin-rules#opt-in-rules).

### Block and skip

- `action block` is decided like `deny_path`. The site's `action` applies, and in
  shadow mode the request is forwarded and recorded in `would_have`. The reason is
  `rule`.
- `action skip` forwards the request without calling the backend. The reason is
  `skip_rule`. To find skip-rule candidates in your access log, see
  [Learn skip rules from the access log](/cli#learn-skip-rules-from-the-access-log).

Block rules are always checked before skip rules. A skip rule never lets through a
request that a block rule matches.

## Matching

Matching uses the normalized request. The forwarded request is never changed by
this.

- **Path**: six readings of the path, see [How it works](/how-it-works#path-readings).
  A block rule's `path` condition matches when any reading matches, and a skip
  rule's `path` condition only when every reading matches. The case is kept, so
  `path` and `path ~` are case-sensitive, as in nginx.
- **Query and form body**: `+` becomes a space, percent-decoding is applied at
  most twice, so a double-encoded escape is undone, and NUL bytes are removed.
- **Header values**: the same decoding as the query, except that `+` is literal.
- **Body**: only the first `inspect_body` bytes, decoded as the query. A body
  condition cannot see later bytes, not even when `decode_form_body` makes the
  router read a form body further for the backend. Multipart structure is not parsed.
- **`client`**: the realip address.

Regexes use the `regex` crate. Matching takes time linear in the input and never
backtracks, so a pattern cannot make a request slow in proportion to a bad input.
Look-around and back-references are not available. A regex may be 512 bytes at
most, and its compiled form is limited to 1 MiB. The configuration holds at most
1000 rules, built-in ones included. Each violation is a configuration error that
names its file and line.

## Order

The complete order is in [How it works](/how-it-works#evaluation-order). In short:
the access list, then the blocklists, then `deny_path`, then block rules, then skip rules, then the
static asset skip, then the model. No failure setting changes the outcome of the
first six.

## Logs

`$rule_id` is the id of the rule that decided the request. It is empty when no
rule did. The built-in `json` format logs it as `rule_id`, and a `log_format` can
include `$rule_id`. The reasons for these decisions are `access_denied`,
`blocklist`, `rule` (also `deny_path`, which has no id) and `skip_rule`. `$blocklist`
has the names of the blocklists that hold the client, whichever check decided. See [Logging](/logging).

## WordPress rules

`examples/rules.d/` has two optional rule files for a WordPress site.
`wordpress.conf` holds skip rules, which spare the decision model the requests that
WordPress sends all the time and that a verdict hardly changes.
`wordpress-block.conf` holds block rules, which refuse requests that scanners send to
every WordPress site and that WordPress itself never sends. Each file works without
the other.

To use a file, copy it to `rules.d/` next to your configuration, and include it from
the top level:

```nginx
include rules.d/wordpress.conf;
include rules.d/wordpress-block.conf;
```

The rules have no `site` line, so they apply to every site in the configuration.
To limit one rule to a site, add a `site` line inside its block, with the name of a
configured site:

```nginx
rule wp-robots {
    site www.example.com;
    # the rest of the rule, as in the file
}
```

### WordPress skip rules

Each rule of `wordpress.conf` skips only the request shapes it names, and a skipped
request is forwarded without a call to the decision backend. In the shapes below,
`<number>` stands for 1 to 20 digits.

- **`wp-public-pages`**: skips `GET` and `HEAD` of `/` when the query holds only
  WordPress's numeric parameters (`p`, `page_id`, `paged`, `cat`, `m` and
  `attachment_id`), a feed (`feed=rss2` or `feed=atom`) or a sitemap. The values are
  digits, or letters, digits and hyphens for a sitemap name. A quote, another
  parameter, a `+` or a newline in the query sends the request to the model. A NUL
  byte is removed before matching, so `p=1%00` matches as `p=1`. Some markup is
  blocked by a built-in rule, such as `<script>`. Other markup matches no built-in
  rule and does not match the skip, so it goes to the model. The trade: a front-page
  view of these shapes gets no model verdict.
- **`wp-post-preview`**: skips `GET` and `HEAD` of `/` when the query is
  `p=<number>&preview=true`, the preview link of a draft as the editor builds it.
  WordPress shows a draft only to a logged-in user who may edit it. Another parameter,
  the two parameters in the other order, or the preview of a page (`page_id`) sends the
  request to the model. The trade: a preview of this shape gets no model verdict.
- **`wp-login-page`**: skips `GET` and `HEAD` of `/wp-login.php` with any query. The
  model does not see that query, because a skipped request makes no backend call. A
  `POST`, which carries the password, still goes to the model. The trade: a query on
  the login page that no built-in rule blocks is never seen by the model. To narrow
  the rule, edit your copy of it and add a `query` line, such as `query ~ "^$";`.
  Then only a request with no query is skipped, and any other query goes to the model.
- **`wp-admin-assets`**: skips `GET` and `HEAD` of `/wp-admin/load-scripts.php` and
  `/wp-admin/load-styles.php` when the query holds only `c` (`0` or `1`), an optional
  `dir` (`ltr` or `rtl`), `load[chunk_0]` to `load[chunk_9]` lists of handle names,
  and a `ver` of 1 to 40 characters. Another parameter, a quote or a newline sends the
  request to the model. The trade: a loader request made of handle names is not seen
  by the model.
- **`wp-admin-screens`**: skips `GET` and `HEAD` of four admin screens with no query:
  `/wp-admin/` (the dashboard, with or without the last slash), `/wp-admin/edit.php`
  (the post list), `/wp-admin/post-new.php` and `/wp-admin/media-new.php`. WordPress
  redirects them to the login page when the visitor is not logged in. Any query,
  another screen or a `POST` sends the request to the model. The trade: these views get
  no model verdict.
- **`wp-admin-post-edit`**: skips `GET` and `HEAD` of `/wp-admin/post.php` when the
  query is `post=<number>&action=edit`, with an optional `message` of 1 to 3 digits that
  a save adds. Another action, such as `trash`, or another parameter sends the request
  to the model. The trade: a view of the edit screen gets no model verdict.
- **`wp-admin-oembed-cache`**: skips `GET` and `HEAD` of `/wp-admin/admin-ajax.php`
  when the query is `action=oembed-cache&post=<number>`, which the classic edit screen
  sends after a save. WordPress runs the action only for a logged-in user. Every other
  admin-ajax action goes to the model. The trade: this request gets no model verdict.
- **`wp-robots`**: skips `GET` and `HEAD` of `/robots.txt` with no query. A query
  sends the request to the model. The trade is small, because the file is plain text.

A skip rule looks only at the method, the path and the query. A skip rule's path
must match in every reading, so `/robots.txt%3Bx` and `/wp-login.php;x` go to the
model. The query is decoded before it is matched, so an encoded `&` or `=` counts as a
separator: `p=12%26preview%3Dtrue` matches `wp-post-preview`. PHP splits the query
before it decodes it, and WordPress reads that value as the number 12.

Headers, cookies and the body of a skipped request are not seen by the model, because a
skipped request makes no backend call. Built-in block rules that look at headers still
run before the skip, so a request with the `sqlmap` user agent is blocked even on
`/robots.txt`.

Block rules still run before these skips. A request that a built-in rule or one of
your own block rules matches is blocked, even when a skip rule also matches. For
example, `GET /wp-login.php?redirect_to=javascript:alert(1)` is blocked by
`vh-xss-002`.

### WordPress block rules

Each rule of `wordpress-block.conf` refuses the request with the site's `action`
before the decision backend is called, and no skip rule lets the request through. A
block rule can refuse a real visitor, so read the trade of each rule, and run the file
on a site in [shadow mode](/rollout) first. The access log then records `would_have`
as `block` for each request the rules would have refused.

- **`wp-file-probes`**: blocks a request, with any method and any query, for
  `/wp-settings.php`, `/wp-load.php` or `/wp-blog-header.php`, for the folder indexes
  `/wp-content/`, `/wp-content/plugins/` and `/wp-content/themes/` (with or without
  `index.php`), for `/wp-includes/blocks/`, and for a PHP file directly in
  `/wp-includes/`, such as `version.php`. No page links to them, and WordPress never
  asks for them over HTTP. A file below a plugin or theme folder, or in a folder below
  `/wp-includes/`, is not matched and goes to the model. `wp-mail.php`,
  `wp-activate.php` and `wp-signup.php` are left out, because post by email and
  multisite use them. The path is matched with its letter case, so on a server that
  ignores the case of file names, write `path ~*` in your copy. The trade: a multisite
  network made before WordPress 3.5 serves its uploads through
  `/wp-includes/ms-files.php`, and the rule blocks them when the server in front
  rewrites to that file before the router sees the request.
- **`wp-nonnumeric-id`**: blocks `GET`, `HEAD` and `POST` of `/` and `/index.php` when
  one of `p`, `page_id`, `paged`, `attachment_id`, `m`, `year`, `monthnum`, `day` and
  `w` in the query string has a value with a character that is not a digit. WordPress
  reads these parameters as numbers, and never builds a link with anything else in one.
  An empty value does not match. `cat` and `author` are left out, because WordPress
  accepts a list or a negative number in them. The rule does not read a form body, and
  it matches only the exact spelling of a name: PHP also reads `%20p` and `page.id` as
  `p` and `page_id`, and an encoded `&` ends the value, so `p=1%26x` is not matched.
  Those requests go to the model. The trade: a reader who follows a link with a stray
  character after the number, such as `?p=123)`, is blocked. So is a site whose theme
  or plugin uses one of the names for its own values, such as `?p=about`. WordPress
  reserves the names, but when yours uses one, remove it from the pattern in your copy.

A block rule's path matches when any [path reading](/how-it-works#path-readings)
matches, so `/wp-settings.php;x` and `/wp-content%2Fplugins%2F` are blocked too. The
paths are those of a WordPress installed at the root of the site. For a WordPress in a
folder, put the folder at the start of each path pattern in your copy.
