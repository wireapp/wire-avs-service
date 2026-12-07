const log = (s) => { document.getElementById('log').textContent += s + '\n'; };
const hex = (n) => [...crypto.getRandomValues(new Uint8Array(n))]
  .map(b => b.toString(16).padStart(2, '0')).join('');

async function post(path, obj) {
  const r = await fetch(path, {method: 'POST',
    headers: {'Content-Type': 'application/json'}, body: JSON.stringify(obj)});
  const t = await r.text();
  if (!r.ok) throw new Error(path + ': HTTP ' + r.status + ' ' + t);
  return t ? JSON.parse(t) : null;
}

async function main() {
  const convid = hex(16), sessid = hex(16);
  const base = {version: '3.0', sessid, src_userid: 'browser',
                src_clientid: '0001', resp: false};
  const result = {convid};
  const pc = new RTCPeerConnection({bundlePolicy: 'max-bundle',
                                    rtcpMuxPolicy: 'require'});
  try {
    const setup = await post('/sft/' + convid, Object.assign({}, base, {
      type: 'CONFCONN', update: false, tool: 'avs', toolver: '10.5.0',
      env: 0, status: 0, selective_audio: false, selective_video: true,
      vstreams: 0}));
    if (!setup || setup.type !== 'SETUP' || !setup.sdp)
      throw new Error('expected SETUP with sdp, got ' + JSON.stringify(setup));
    log('got SETUP offer, ' + setup.sdp.length + ' bytes');

    await pc.setRemoteDescription({type: 'offer', sdp: setup.sdp});
    await pc.setLocalDescription(await pc.createAnswer());
    if (pc.iceGatheringState !== 'complete')
      await new Promise(res => {
        pc.onicegatheringstatechange = () => {
          if (pc.iceGatheringState === 'complete') res(); };
        setTimeout(res, 3000);
      });

    await post('/sft/' + convid, Object.assign({}, base, {
      type: 'SETUP', resp: true, sdp: pc.localDescription.sdp,
      props: {videosend: 'false', screensend: 'false', audiocbr: 'false',
              muted: 'false'}}));
    log('sent SETUP answer');

    const state = await new Promise(res => {
      const done = () => {
        const s = pc.connectionState;
        if (s === 'connected' || s === 'failed') res(s);
      };
      pc.onconnectionstatechange = done;
      done();
      setTimeout(() => res(pc.connectionState), 15000);
    });
    result.connectionState = state;
    log('connectionState ' + state);

    const stats = await pc.getStats();
    stats.forEach(s => {
      if (s.type === 'transport') result.transport = s;
      if (s.type === 'candidate-pair' && s.nominated && s.state === 'succeeded')
        result.pair = {local: s.localCandidateId, remote: s.remoteCandidateId};
    });
  } catch (e) {
    result.error = String(e);
    log('error ' + e);
  }
  result.userAgent = navigator.userAgent;
  await post('/result', result);
  pc.close();
}
main();
