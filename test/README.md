# sftd tests

The end-to-end tests that drive clients with sftloader (`../wire-avs`) and
use Wire's coturn (`../wire-coturn`) live in the
[wire-avs-test](https://github.com/wireapp/wire-avs-test) repo, since they
cover these repos together. It expects this repo next to it
(`../wire-avs-service`):

| wire-avs-test | What it checks |
|---|---|
| `federation/run.py` | SFT federation over TURN: video between clients on different SFTs, tile switching, CONF_STREAMS recovery; native or in Linux containers |
| `memleak/run.py` | Memory leak soak: heap/RSS/fd/thread growth over rounds of calls |
| `stress/run.py` | Crash stress: randomized client/peer/shutdown chaos until an sftd dies |

Here, next to the code they test or patch:

| Here | What it is |
|---|---|
| `browser/run.py` | A real browser (headless Chrome) as a client: ICE + DTLS handshake with sftd |
| `federation/*.patch` | sftd fault-injection patches for the federation test |
| `stress/make-asan.sh` | Builds `./sftd-asan` for the stress test |

`browser/run.py` uses only the Python 3 standard library and writes all logs
to a work directory (`--workdir`, default: a new temp dir); `--help` lists
the options. Exit code: 0 = pass, 1 = a check failed, 2 = setup error.

## Fault-injection patches

Not applied in the tree; usage is at the top of each patch:

- `federation/sft-test-faults.patch`: drops CONF_STREAMS to other SFTs
  (`--case lost-streams`)
- `federation/sft-dtls-loss.patch`: DTLS packet loss (env
  `SFT_TEST_DTLS_LOSS*`)

## stress/make-asan.sh

Builds `./sftd-asan` (sftd's own sources with ASan + UBSan, Linux) for
wire-avs-test `stress/run.py --sftd ../wire-avs-service/sftd-asan`.

## browser/run.py

Checks that a browser can connect to sftd, and what DTLS it negotiates
(version, cipher, SRTP profile). It starts one sftd and a small local web
server and opens a page in headless Chrome. The page joins a call like a
client: it POSTs a CONFCONN to `/sft/<convid>`, answers the SFT's SETUP
offer in an `RTCPeerConnection` and POSTs the SETUP response. No media is
sent, so it only checks ICE + DTLS (+ SRTP keying). No sftloader, coturn
or browser automation library is needed.

```
python3 test/browser/run.py --sftd ./sftd
python3 test/browser/run.py --sftd ./sftd --pqc   # Chrome field trial
                                                  # WebRTC-EnableDtlsPqc
```

Chrome is taken from `--chrome` or `$CHROME_BIN` (default: the macOS
`/Applications/Google Chrome.app` path). The output shows Chrome's
`RTCTransportStats` (`tlsVersion` FEFD = DTLS 1.2, FEFC = DTLS 1.3,
`dtlsCipher`, `srtpCipher`) and sftd's `DTLS established` line. Chrome
does not expose the key-exchange group; on sftd builds that log it (the
`reflow(...): DTLS version=... group=...` line) it is printed too.
The test passes if the connection comes up; check the
printed version/group yourself.

Results so far (2026-12-04, Chrome 158 headless, macOS): against an sftd
built with BoringSSL, stock Chrome negotiates DTLS 1.3 with
X25519MLKEM768 and no HelloRetryRequest, without any field trial; against
the OpenSSL sftd it falls back to DTLS 1.2 with ECDHE.
