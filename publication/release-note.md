# sftd 5.2.1

A fix release for video quality, federated calls and stability. Video sent by clients reaches the SFT at the bitrate it should, video between federated SFTs no longer goes missing, a switched video tile no longer shows the previous user, the SFT reports packet loss correctly after a network outage, and sftd no longer crashes under load or on shutdown. Nothing changes in the chart or its values.

## Before upgrading

- Coming from 5.2.0: nothing to change. The chart and its values are the same as in 5.2.0.
- Coming from a `5.0.x` build: follow the "Before upgrading" section of the [5.2.0 release note](https://github.com/wireapp/wire-avs-service/blob/v5.2.0/publication/release-note.md) first.
- Install the chart, version `5.2.1`, from `charts-avs` or from `oci://quay.io/wire/charts/stable/sftd`.

## What's new

- **Video quality**: the bandwidth feedback the SFT sends to clients (transport-cc) carried a timing error that made clients believe the network was congested. Clients kept the video they send to the SFT at 100-200 kbps, a few frames per second at low resolution. They now reach their normal bitrate: in a three-user test, from 3.5 fps at 320x180 to 11 fps at 640x360.
- **Federated video**: when users of a backend joined a call through more than one SFT, or through an SFT that is not the call's host, their video could be missing for the users of the other SFTs, in one or both directions. Every SFT of a federated call now learns the video streams of every participant, wherever they joined, and SFTs resend them every 5 seconds, so video recovers when a message between SFTs is lost.
- **Wrong user in a video tile**: when a video tile switched to another participant, the receiver showed the previous participant's video, labelled with the new participant's name, until the next keyframe. The SFT now waits for a keyframe of the new participant before switching, and asks for one right away. Video whose sender cannot be identified is no longer forwarded, so it can no longer show up in another user's tile (possible since 5.0.99).
- **Federated calls with a lost SFT**: when a federated SFT went away without ending its calls (crash, kill, network loss), the other SFTs kept the call and a ghost participant until they restarted, and a draining SFT never exited. SFTs now check each other every 10 seconds and end the call 45 seconds after they last heard from the peer.
- **Packet loss reports**: the reception reports (RTCP RR) the SFT sends to clients describe the loss on the client's connection to the SFT. After an outage of more than about 30 packets (0.6 seconds of audio, or a lost video keyframe), the SFT took the gap for a restart of the sender and set its counters back to zero, so clients saw no loss for the outage and a cumulative loss of zero afterwards. The whole loss is now reported.
- **Calls left behind by clients**: a client that left after DTLS was up but before its data channel was, kept its call, and its memory, on the SFT for about 5 minutes. Such calls now end after 45 seconds.
- **Stability**: sftd no longer crashes in calls where many users leave and join (crashes within minutes with 80 users rejoining), on a malformed message from a federated SFT, on the `/debug` endpoint during a call, or at the end of a SIGTERM drain.

---

## Details

### Fixes

- Transport-cc feedback reference time quantization, which kept client video at a low bitrate
- Transport-cc feedback hardened against duplicate, reordered and late packets and sequence jumps
- Video ssrcs sent to every federated SFT, relayed by the host, and kept until the participant is known
- Video ssrcs sent by a non-host SFT federating over TURN
- Video ssrcs resent between federated SFTs every 5s, so a lost message no longer leaves a participant without video for the rest of the call
- Video from an unknown source no longer forwarded to clients
- A video stream switches to a new source only at a keyframe
- Federated SFTs ping each other and end calls with a peer not heard from in 45s
- Client calls end when their data channel is not up 45s after the answer
- RTCP RR loss statistics no longer reset on a gap of 30 or more packets (RFC 3550 dropout and misorder limits), and a negative cumulative loss is clamped only when out of range
- Data channel payload list locked, which was corrupted under heavy join and leave
- Crash on a malformed message from a federated SFT (warning format arguments)
- Crash of the `/debug` endpoint when calls are active
- Crashes at the end of a SIGTERM drain with calls still present (workers, timers, groups freed before calls)
- Crash of non-host SFTs starting a federated call on macOS builds (libc `memset_s` shadowed)

### Maintenance

- SFT federation end-to-end test (`test/federation`), with video tile switching and lost stream message cases
- Memory leak soak test (`test/memleak`) and crash stress test (`test/stress`)
- Every RTCP RR the SFT sends is logged at debug level (`RR_TX`)
