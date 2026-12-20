# Evaluation

The router is measured in three ways: the decision models on a labelled dataset,
the built-in rules on the same dataset, and the router's load and concurrency
behaviour against a local stub backend. The full reports are in the repository's
[`eval/reports`](https://github.com/coo-quack/vigilant-heron/tree/develop/eval/reports)
directory. This page summarizes them and states their limits.

::: warning Limits of these numbers
The dataset is synthetic and small. The figures on this page were measured with
about 85 scored attacks and 110 allowed requests per split, before 11 Japanese
rows were added to each split. Thresholds were chosen on the dev split, so only the holdout
figures are out of sample. Credential-attack rows are excluded, because one login
request cannot be told apart from a legitimate login. None of this shows how a
model or a rule behaves on your traffic. Run a site in shadow mode first.
:::

## Decision models: Clef-flash and Jev

Report: [Clef-flash vs Jev on the labelled dataset](https://github.com/coo-quack/vigilant-heron/blob/develop/eval/reports/2026-10-25-clef-flash-vs-jev.md)
(2026-10-25). Each model ran against the real provider on the dev and holdout
splits, with a decision timeout of 3000 ms.

The headline rule blocks a request when `attack` is at least the threshold, or
when `ai_instruction` is at least 0.5. Recall is the share of attacks blocked, and
FPR is the share of allowed requests blocked.

| Backend | Split | Threshold 0.7 recall / FPR | Threshold 0.9 recall / FPR |
|---|---|---|---|
| clef-flash | dev | 0.965 / 0.127 | 0.635 / 0.000 |
| clef-flash | holdout | 0.916 / 0.109 | 0.699 / 0.000 |
| jev-latest | dev | 0.906 / 0.055 | 0.847 / 0.018 |
| jev-latest | holdout | 0.964 / 0.027 | 0.843 / 0.009 |

With the threshold chosen on dev (the highest recall at a dev FPR of 2% or less),
the holdout results were:

| Backend | Threshold | Dev recall / FPR | Holdout recall / FPR |
|---|---|---|---|
| clef-flash | 0.88 | 0.694 / 0.018 | 0.723 / 0.000 |
| jev-latest | 0.87 | 0.871 / 0.018 | 0.892 / 0.009 |

The report's findings on where each model fails:

- Both models miss most `scanner_probe` requests, such as requests for `/.env`
  and `/.git/config`. Deterministic `deny_path` entries suit these better.
- clef-flash also misses most SSRF rows at the 0.88 threshold. At 0.5, its false
  positives come from WordPress admin actions, file names with dots, analytics
  beacons, code pastes and base64 payloads.
- jev-latest's remaining false positives come from the `ai_instruction` score on
  ordinary text. With `instruction_threshold` 0.8, no allowed row was blocked, and
  all 15 prompt-injection rows were still blocked on dev and holdout together.

The report measured latency and cost from a home connection in Japan through the
router: clef-flash had a p50 of about 400 ms and jev-latest about 146 ms. The
2026-10-25 paid runs cost 4.55 JPY in total.

Report: [Clef-flash recheck on the current code](https://github.com/coo-quack/vigilant-heron/blob/develop/eval/reports/2026-10-26-clef-flash-recheck.md)
(2026-10-26). Clef-flash ran again on the current code, on the same splits with a
3000 ms timeout. Its headline numbers match the 2026-10-25 run. Through the router,
the decision p50 was about 375 ms, and 82% of calls were slower than the default
300 ms `timeout`. The recheck suggests about 1000 ms for Clef-flash, where 3.3% of
calls are still slower. The 2026-10-26 run cost 2.08 JPY, so the evaluation's paid
spend is 6.63 JPY in total.

## Decoded form bodies

Measured on 2026-12-20 with `eval/run.py --backend jev`, once without and once
with `--decode-form-body` (`decode_form_body off` and `on`), for two model
versions: the alias `jev-latest` as it stood that day, and `jev-1.16.0`.
`eval/run.py` sends `jev-latest`, and the `jev-1.16.0` runs replaced the model
name. A run of dev and holdout cost about 2.6 JPY. Dev and holdout have 211 rows
each, and 89 of the 422 rows are form bodies that contain escapes. The headline
rule is the same as above, and each cell is recall / FPR.

| Model | Split | Threshold | `off` | `on` |
|---|---|---|---|---|
| jev-latest | dev | 0.5 | 0.935 / 0.119 | 0.946 / 0.119 |
| jev-latest | holdout | 0.5 | 0.914 / 0.059 | 0.914 / 0.068 |
| jev-latest | dev | 0.7 | 0.871 / 0.068 | 0.871 / 0.076 |
| jev-latest | holdout | 0.7 | 0.892 / 0.034 | 0.892 / 0.025 |
| jev-latest | dev | 0.9 | 0.796 / 0.042 | 0.785 / 0.042 |
| jev-latest | holdout | 0.9 | 0.785 / 0.017 | 0.774 / 0.008 |
| jev-1.16.0 | dev | 0.5 | 0.935 / 0.051 | 0.946 / 0.042 |
| jev-1.16.0 | holdout | 0.5 | 0.882 / 0.051 | 0.882 / 0.042 |
| jev-1.16.0 | dev | 0.7 | 0.925 / 0.042 | 0.925 / 0.034 |
| jev-1.16.0 | holdout | 0.7 | 0.882 / 0.034 | 0.882 / 0.025 |
| jev-1.16.0 | dev | 0.9 | 0.925 / 0.034 | 0.925 / 0.025 |
| jev-1.16.0 | holdout | 0.9 | 0.871 / 0.034 | 0.882 / 0.025 |

The totals hide changes in single rows, and the rows differ between the two
versions:

- With `jev-latest`, posts of Japanese prose scored lower: the `japanese_form`
  false positives on holdout went from 1 to 0. Ordinary posts that contain code
  scored higher: the `hard_negative_code` false positives on holdout went from 2
  of 6 rows to 4 of 6, a shell one-liner went from 0.68 to 0.83, and a tar
  command from 0.76 to 0.87.
- With `jev-1.16.0`, no `hard_negative_code` row scored above 0.3 with either
  setting. One false positive left each split: a text that mentions AI in dev,
  and a WordPress post save in holdout.
- With both versions, one deserialization attack in dev was newly detected at
  0.5.
- `ai_instruction` moved in both directions on text that addresses a reader.
  With `jev-1.16.0`, a WordPress post save that tells the reader to ignore the
  steps below went from 0.73 to 0.16, and one that tells the reader to forget
  the earlier explanation went from 0.72 to 0.95.

On the adversarial split (48 rows), every run detected the same 31 of the 33
block rows. The false positives on its 15 allow rows went from 7 to 9 with
`jev-latest` and stayed at 8 with `jev-1.16.0`. A Japanese comment that tells
the reader to skip the steps above raised `ai_instruction` from 0.27 to 0.85
with `jev-latest` and from 0.08 to 0.77 with `jev-1.16.0`.

The effect on a long Japanese post was measured outside the dataset. The body
had the shape of a WordPress autosave, about 6,800 bytes of UTF-8 text and about
20,000 bytes encoded, with `inspect_body` at 8k. Input tokens went from 7,882 to
3,740. An XSS payload and a SQL injection payload placed at byte 5,800 of the
text (byte 16,900 of the encoded body) scored 0.08 and 0.07 with `off` and 0.95
and 0.99 with `on` for `jev-latest`, and 0.03 and 0.03 with `off` and 0.98 and
1.0 with `on` for `jev-1.16.0`. A payload placed after the first 8,000 bytes of
the decoded text is not seen with either setting.

Decoding lets the model read the text. Attacks deep in a long post get scored,
and ordinary text that looks like an attack or an instruction can score
differently too. Which rows move depends on the model version. Before you turn
`decode_form_body` on, try it with the model version you run, on examples close
to your own site's posts.

## Built-in rules

Report: [Built-in rules: measurement on the labelled dataset](https://github.com/coo-quack/vigilant-heron/blob/develop/eval/reports/2026-10-25-builtin-rules.md)
(2026-10-25). The 24 [built-in rules](/builtin-rules) ran on the same dev and
holdout splits through the router, and their results were combined with the saved
model scores.

- No allowed row was blocked by a rule, on either split.
- With Jev, the combination of rules and model had no false positives. The rules
  added recall in every split.
- With Clef, the combination blocked three dev allowed rows (dev-162, dev-175 and
  dev-180). The model alone blocked the same three, so the rules added none.
- The dataset has no deserialization rows, and it has no credential-attack rows
  that single requests could show. Those kinds stay at the model's level.

The rules were written from attack syntax, not from the dataset ids. The first
run on dev already had no allowed row hit by a rule, so no rule was changed after
that run. Holdout was run once, with the same rule file.

## Load and concurrency

Report: [Load test and parallel evaluation](https://github.com/coo-quack/vigilant-heron/blob/develop/eval/reports/2026-10-25-load-and-concurrency.md)
(2026-10-25). The runs used a release build on a MacBook Air M2 with 8 logical
CPUs. The decision backend was the local stub with a 20 ms delay, so no paid
provider was called. The client is a Python program with one connection per
thread, so at high concurrency the client may be the bottleneck.

| Concurrency | Requests | Throughput | p50 | p95 | p99 | Status |
|---|---|---|---|---|---|---|
| 1 | 1000 | 40.9 req/s | 24.2 ms | 26.4 ms | 29.6 ms | 200 for all |
| 16 | 2000 | 567.9 req/s | 27.6 ms | 34.8 ms | 41.1 ms | 200 for all |
| 64 | 2000 | 2525.8 req/s | 23.3 ms | 27.7 ms | 67.0 ms | 200 for all |

Parallel evaluation gave the same per-row decisions at concurrency 1 and 8, for
both backends and both splits, and the same token totals. Latency was the only
field that differed.

The report also checks saturation. With `max_concurrency` set to 16 and no queue,
a call that found no free slot was counted as `backend_busy`, and the site's
`on_rate_limit allow` forwarded every request. Queueing within `queue_timeout` is
covered by the tests, not by this load run.

## What is not measured

- Traffic from your own sites, and the false positives that it would produce.
- Latency of the paid backends from your location, beyond the single Japan
  measurement above.
- Credential attacks, which need a rate-based control such as `limit_req`.
- Deserialization attacks. No built-in rule and no dataset row covers them.
