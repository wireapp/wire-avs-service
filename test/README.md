# sftd test harnesses

Local end-to-end tests for sftd. They run natively on 127.0.0.1, use only
the Python 3 standard library, and write all logs to a work directory
(`--workdir`, default: a new temp dir). Each script's docstring has the
full description and options (`--help`). Exit code: 0 = pass, 1 = a check
failed, 2 = setup error.

Most harnesses drive clients with sftloader (`../wire-avs`,
`make sftloader`) and use Wire's coturn (`../wire-coturn`) for federation.

| Harness | What it checks |
|---|---|
| `federation/run.py` | SFT federation over TURN: video between clients on different SFTs, tile switching, CONF_STREAMS recovery |
| `memleak/run.py` | Memory leak soak: heap/RSS/fd/thread growth over rounds of calls |
| `stress/run.py` | Crash stress: randomized client/peer/shutdown chaos until an sftd dies |
| `browser/run.py` | A real browser (headless Chrome) as a client: ICE + DTLS handshake with sftd |

## federation/run.py

```
python3 test/federation/run.py --case control \
    --sftd ./sftd --sftloader ../wire-avs/sftloader \
    --certs ../wire-coturn/test --coturn <path to turnserver>
```

Cases: `star` (default, host + 2 non-host SFTs), `control` (host + 1),
`tiles` (rotating video tiles), `lost-streams` (needs an sftd built with
`federation/sft-test-faults.patch`, see the top of the patch).

`federation/sft-dtls-loss.patch` adds DTLS packet loss to sftd for
handshake-under-loss tests (env `SFT_TEST_DTLS_LOSS*`, see the top of the
patch).

## memleak/run.py

Topologies `single`, `fed2`, `fed3`; call modes `clean`, `abrupt`,
`mixed`. On macOS it samples the malloc heap with `heap`; `--leaks` adds
MallocStackLogging attribution.

## stress/run.py

```
python3 test/stress/run.py --guard-malloc --time 1800      # macOS
test/stress/make-asan.sh                                  # Linux:
python3 test/stress/run.py --sftd ./sftd-asan --time 1800  # ASan
```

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
