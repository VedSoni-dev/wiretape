# wiretape

Record an agent run on the wire. Replay it offline, byte for byte. Fork it at any step.

wiretape is a local proxy between an agent and its model API. It works with any agent that honours
`ANTHROPIC_BASE_URL` or `OPENAI_BASE_URL`, in any language, with no SDK to add.

```sh
wiretape record -o run.tape -- python agent.py
wiretape replay run.tape    -- python agent.py              # no network, no API key
wiretape fork run.tape --at 12 -o new.tape -- python agent.py   # replay 0..11, then go live
```

When the agent does something the tape has not seen, replay stops it and says where:

```
first divergence: event 0 (POST /anthropic/v1/messages) differs from recorded event 0
  /messages/0/content: recorded "hello", got "goodbye"
```

That makes a recorded run a regression test: change the harness, replay, and exit code 3 means the
model would have seen something different.

## Install

```sh
cargo install --git https://github.com/VedSoni-dev/wiretape
```

## Tools

A tool's output goes into the next request, so a tool that prints a timestamp would diverge on
every replay. Run it through the tape and it executes once, when recording:

```sh
wiretape exec -- git status
wiretape exec --stdin -- psql < query.sql
```

Under `replay`, a command that is not on the tape is refused, not run.

## Commands

| | |
|---|---|
| `record -o T -- CMD` | run CMD and record it |
| `replay T -- CMD` | answer CMD from the tape only |
| `fork T --at N -o T2 -- CMD` | answer from the first N events, then go live. T2 is complete by itself |
| `exec -- CMD` | run a tool through the tape |
| `show T [N]` | list events with time to first byte, or print one in full |
| `diff A B` | first event where two runs differ |
| `verify T` | check every frame's hash |

- `--ignore /metadata/user_id` leaves a JSON pointer out of matching. `*` matches any key or index.
- `--timing original` replays each chunk at its recorded time. The default is immediately.
- `--strict` fails if part of the tape was never asked for.
- `--upstream NAME=URL` adds or replaces a provider. The agent finds it in `NAME_BASE_URL`.

## How it works

**Matching.** Agents issue requests in parallel, so arrival order is not stable. Requests are matched
by a BLAKE3 hash of method, path and canonical JSON body. Identical requests, such as retries, get
their recorded answers in order. A recorded 429, a stream that died halfway and a refused connection
all replay as they happened.

**Storage.** Agents resend their whole history every turn, so a verbatim log grows with the square of
the turn count. A request body is stored as a splice of one of the last eight: shared prefix, shared
suffix, and the new bytes between.

**Crashes.** The tape is append-only and each event is a single `write`. Killing wiretape loses at most
the events still in progress. Frames are hash-chained, so a damaged tape is an error, not a strange
replay. There is no `fsync`, so a power cut can lose more.

**Secrets.** Request headers are never stored, nor are `Set-Cookie` headers. Credential query
parameters are redacted. Prompts, responses and tool output *are* stored, in a file only you can read.
Look through a tape before sharing it.

## Latency

Chunks are forwarded before they are recorded. For 2 KB requests to a local upstream over loopback,
in microseconds, on an M1 Pro that was also doing other work:

| | p50 | p99 | p99.9 |
|---|---|---|---|
| direct | 132 | 165 | 223 |
| through `record` | 292 | 404 | 557 |
| from `replay` | 143 | 218 | 306 |

Reading and verifying a 21,000-event tape takes about 50 ms. Reproduce with
`cargo run --release --example latency`.

## Limits

- HTTP and server-sent events only. No WebSockets, so no realtime APIs.
- `exec` holds a tool's output until it exits, and does not record its working directory or
  environment.
- Randomness and clocks inside the agent are not controlled. If they reach a request, use `--ignore`
  or replay will report them.
- The agent must use the base URL variable. Traffic that ignores it is not seen.
- Tested on macOS.

## Tests

`cargo test` runs the real binary against an upstream that streams, rate-limits, redirects and hangs
up. The end-to-end tests need `python3`.

MIT
