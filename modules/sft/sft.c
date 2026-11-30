/*
* Wire
* Copyright (C) 2019 Wire Swiss GmbH
*
* This program is free software: you can redistribute it and/or modify
* it under the terms of the GNU General Public License as published by
* the Free Software Foundation, either version 3 of the License, or
* (at your option) any later version.
*
* This program is distributed in the hope that it will be useful,
* but WITHOUT ANY WARRANTY; without even the implied warranty of
* MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
* GNU General Public License for more details.
*
* You should have received a copy of the GNU General Public License
* along with this program. If not, see <http://www.gnu.org/licenses/>.
*/

#define _DEFAULT_SOURCE
#include <string.h>
#include <unistd.h>
#include <ctype.h>
#include <sys/time.h>
#include <sodium.h>

#include <re.h>

#include <avs_log.h>
#include <avs_string.h>
#include <avs_zapi.h>
#include <avs_icall.h>
#include <avs_stats.h>
#include <avs_econn.h>
#include <avs_econn_fmt.h>
#include <avs_msystem.h>
#include <avs_dict.h>
#include <avs_keystore.h>
#include <avs_ecall.h>
#include <avs_uuid.h>
#include <avs_service.h>
#include <avs_service_turn.h>
#include <avs_audio_level.h>

#if USE_RTX
#include "jbuf.h"
#endif

#include "zauth.h"
#include "gnack.h"
#include "dep_desc.h"


#define SFT_TOKEN "sft-"

/* Use libre internal rtcp function */
#define	RTCP_PSFB_FIR  4   /* FULL INTRA-FRAME */

#define RTCP_RTPFB_TRANS_CC  15
#define RTCP_RTPFB_REMB      15

#define EXTMAP_AULEVEL 1
#define EXTMAP_VIDEO_WSEQ  3
#define EXTMAP_VIDEO_RID 4
#define EXTMAP_VIDEO_DD 6
#define EXTMAP_VIDEO_GFH 11


#define AUDIO_LEVEL_SILENCE 110
#define AUDIO_LEVEL_ABS_SILENCE 127
/* How much louder (in dB) a speaker must be to take over an occupied stream */
#define AUDIO_LEVEL_STEAL_MARGIN 3

#define RTP_LEVELK 0.5f

#define DEBUG_PACKET 0

#define VIDEO_JBUF_MIN  6
#define VIDEO_JBUF_MAX 24

#define PT_VP8 100
#define PT_RTX 101

#define RID_HI "h"
#define RID_LO "l"

#define GFH_MASK_SOF 0x80
#define GFH_MASK_DEP 0x08


#define TEST_QUALITY_SWITCH 0


enum select_mode {
	SELECT_MODE_NONE = 0x0,
	SELECT_MODE_LEVEL = 0x1,
	SELECT_MODE_LIST = 0x2		  
};

extern int rtcp_rr_encode(struct mbuf *mb, const struct rtcp_rr *rr);

#define SFTLOG(level, fmt,  ...) \
	loglv(level, "sft:%s(%p): "fmt, __FUNCTION__, __VA_ARGS__)


#define SFT_USERID "sft"
#define SFT_PORT 8585
#define SFT_STATS_PORT 49090
//#define SFT_PORT 8282
//#define SFT_STATS_PORT 49091

#define ENTROPY_LENGTH 16

struct sft {
	struct msystem *msys;
	struct httpd *httpd;
	struct httpd *httpd_stats;
	struct httpd *httpd_sft_req;
	struct dict *calls;
	struct dict *groups;
	struct {
		struct dict *calls;
		struct list ecalls;
	} provisional;
	struct sa mediasa;
	char uuid[64];
	const char *url;
	uint32_t seqno;

	struct {
		uint64_t call_cnt;
		uint64_t group_cnt;
	} stats;
	
	struct list ecalls;

	struct list cbl; /* client blacklist */

	struct {
		char username[256];
		char credential[256];
	} fed_turn;

	uint64_t start_ts;

	size_t workerc;
	struct worker *workerv;

	struct lock *lock;

	struct tmr tmr_terminate;
	bool closing; /* module_close: workers are gone */
};

static struct sft *g_sft = NULL;

struct sft_conn {
	struct http_conn *hc;
	char *memberid;

	struct le le;
};

struct query_param {
	char *key;
	char *val;
};

struct call;
struct group {
	char *id;	
	struct list calll; /* list of calls in this group */
	struct list remotel; /* list of remote participants */
	bool started;
	uint32_t seqno;
	uint32_t part_ix;
	uint64_t start_ts;
	bool isfederated;
	struct {
		struct call *call;
		bool ishost;
	} sft;
	struct {
		bool isready;
		struct turn_conn *tc;
		struct list tcl;
		struct udp_helper *uh;
		struct sa relay_addr;
		char relay_str[128];
		struct list pendingl;		
	} federate;
};

typedef int (sft_task_h) (struct call *call, void *arg);

struct task_arg {
	sft_task_h *h;
	struct call *call;
	void *arg;
};

struct sft_req_ctx {
	struct call *call;
	void *arg;
	struct mbuf *mb_body;
	struct http_req *http_req;
};

struct pending_msg {
	char *msg;
	struct call *call;
	struct le le;
};

struct nack_entry {
	uint32_t ssrc;
	uint16_t seq;
	int nlost;
};

/* Video ssrcs received in a CONF_STREAMS for a participant that we
 * do not know about yet (the CONF_PART introducing it has not arrived).
 * Applied once the participant shows up.
 */
struct pending_stream {
	char userid[ECONN_ID_LEN];
	char clientid[ECONN_ID_LEN];
	uint32_t hi;
	uint32_t lo;

	struct le le;
};

#define TIMEOUT_SETUP 10000
#define TIMEOUT_CONN 45000
/* Time from the client's SETUP/UPDATE response until the data channel
 * is up (ICE + DTLS + SCTP), see call_setup_wait_dc().
 */
#define TIMEOUT_DC_SETUP TIMEOUT_CONN
/* PING-Req interval on SFT <-> SFT calls, see sft_ping_start() */
#define TIMEOUT_SFT_PING 10000
/* CONF_STREAMS resync interval on SFT <-> SFT calls,
 * see sft_streams_start()
 */
#define TIMEOUT_SFT_STREAMS 5000
#define TIMEOUT_RR 500
#define TIMEOUT_TWCC 64
/* Max transport seq distance from the expected base before resyncing */
#define TWCC_MAX_SEQ_GAP 1000
#define TIMEOUT_PROVISIONAL 10000
#define TIMEOUT_VIDEO_HI_FRAME 800
#define TIMEOUT_SCREENSHARE_HI_FRAME 3000
/* A selective stream not forwarded to for this long is considered free.
 * Must be above the Opus DTX interval (400ms).
 */
#define TIMEOUT_STREAM_IDLE 1000
/* A selective audio stream is kept by its source for this long after
 * it went silent, so that pauses in speech do not cause the source
 * to lose and regain a stream. Silent sources can still be taken
 * over by anyone who is talking.
 */
#define TIMEOUT_STREAM_HOLD 1500

/* RTP clock rates in ticks per ms */
#define RTP_KHZ_AUDIO 48
#define RTP_KHZ_VIDEO 90

/* Largest packet/frame duration (in ts units) we trust as a step,
 * and the step to use when the duration is unknown.
 * Audio: 120ms is the largest Opus packet.
 * Video: 1s covers low framerate screenshare, default is 100ms.
 */
#define MAX_DUR_AUDIO (120 * RTP_KHZ_AUDIO)
#define MAX_DUR_VIDEO (1000 * RTP_KHZ_VIDEO)
#define DEFAULT_DUR_VIDEO (100 * RTP_KHZ_VIDEO)


/* Moved to avs_service as cmdline param or default
 * #define TIMEOUT_FIR 3000
 */

#define TIMEOUT_FB 400

/* Min interval between on-demand keyframe requests to one source */
#define KEYFRAME_REQ_INTERVAL 500
/* Warn if a stream waits this long for a new source's keyframe */
#define TIMEOUT_SWITCH_WARN 3000

#define RTP_SEQ_MOD (1<<16)

/* RFC 3550 A.1. A sequence number jump of MAX_DROPOUT or more is taken
 * as a sender restart and resets the stats, so it must be well above
 * any burst of loss we want to report (3000 is ~60 s of audio).
 */
#define SSRC_MIN_SEQUENTIAL 2
#define SSRC_MAX_DROPOUT    3000
#define SSRC_MAX_MISORDER   100

struct ssrc_stats {
	uint32_t ssrc;
	
	bool isset;
	uint64_t first_ts;
	uint32_t first_rtp_ts;
	int freq_ms;
	
	uint32_t cycles;
	uint32_t received;
	uint32_t received_prior;
	uint32_t expected_prior;

	uint16_t max_seq;
	uint32_t base_seq;
	uint32_t bad_seq;

	uint32_t probation;      /* sequ. packets till source is valid */
	uint32_t transit;        /* relative trans time for prev pkt */
	uint32_t jitter;         /* estimated jitter */	
};


struct transpkt {
	uint16_t seqno;
	uint64_t ts;

	struct le le;
};


struct twcc_arg {
	struct call *call;
	struct twcc *twcc;
	uint32_t rssrc;
};

struct twcc {
	uint64_t refts;
	uint64_t fbcnt;
	//uint8_t fbcnt;
	int seqno;
	int resync_seq; /* far-away seq seen once, -1 if none */
	uint64_t now;
	uint64_t prevts;
	struct list pktl;

	uint32_t lssrc;
	uint32_t rssrc;

	struct tmr tmr;

	bool running;
	
	struct twcc_arg ta;
	struct lock *lock;
};

#define NUM_RTP_STREAMS 5

//#define NUM_RTP_STREAMS_AUDIO 2
//#define NUM_RTP_STREAMS_VIDEO 2

enum rtp_stream_type {
        RTP_STREAM_TYPE_NONE  = 0,
        RTP_STREAM_TYPE_AUDIO = 1,
        RTP_STREAM_TYPE_VIDEO = 2,
	RTP_STREAM_TYPE_ANY = 3
};

enum video_stream_q {
	VIDEO_STREAM_Q_ANY = 0,
	VIDEO_STREAM_Q_LO = 1,
	VIDEO_STREAM_Q_HI = 2,
};

struct rtp_stream {
	enum rtp_stream_type type;

	uint32_t ssrc;
	uint16_t seq;
	uint32_t ts;

	uint8_t level;

	uint32_t current_ssrc;
	uint16_t last_seq;
	uint32_t last_ts;
	uint64_t last_used;
	uint64_t last_active; /* last time the source was not silent */
	uint32_t dur[2];   /* last two packet durations (ts units) */

	enum video_stream_q q;
	enum video_stream_q old_q;
	bool change;

	/* Video: the source (participant ssrcv) this stream forwards,
	 * and a new source that waits for its first keyframe before
	 * it takes over the stream, see video_source_switch().
	 */
	uint32_t src_ssrcv;
	uint32_t pending_ssrcv;
	uint64_t pending_ts;
	bool pending_warned;

	struct gnack_rtx_stream rtx;
};

struct video_stream {
	char *userid;
	uint32_t ssrc;
	int ix;
	enum video_stream_q q;

	struct le le;
};

struct call {
	struct http_conn *hconn;
	
	char *sft_url;
	struct sa sft_tuple;
	uint16_t sft_cid;
	char *origin_url;
	char *userid;
	char *clientid;
	char *callid;
	char *sessid;

	struct ver_elem ver;

	struct zapi_ice_server *turnv;
	size_t turnc;
	
	struct {
		struct {
			struct rtp_stream *v;
			int c;
		} rtps;
		
		uint32_t ssrc;
		struct ssrc_stats stats;

		int level;

		bool is_selective;
		uint32_t *ssrcv;
		int ssrcc;
	} audio;
	struct {
		uint32_t ssrc;
		struct {
			struct rtp_stream *v;
			int c;
		} rtps;

		struct {
			enum select_mode mode;
			struct list streaml;
		} select;
		
		struct {
			uint32_t ssrc;			
			struct dep_desc *dd;
			uint8_t fir_seq;
			struct ssrc_stats stats;
			uint64_t ts;
		} hi;

		struct {
			uint32_t ssrc;
			struct dep_desc *dd;
			uint8_t fir_seq;
			struct ssrc_stats stats;
		} lo;

		bool started;
		bool is_selective;
		uint32_t *ssrcv;
		uint32_t *rtx_ssrcv;
		int ssrcc;
#if USE_RTX
		struct jb *jb;
#endif
		uint64_t last_ts;
		struct tmr tmr_ssrcv;
		uint64_t last_kf_req; /* last on-demand keyframe request */
	} video;

	struct sft *sft;
	struct group *group;
	//uint64_t join_ts;
	uint32_t part_ix;
	struct icall *icall;
	struct mediaflow *mf;
	struct econn_props *props;

	bool muted;
	bool screenshare;
	bool update;
	bool dc_estab;
	bool active;
	bool alive;

	struct list partl;
	struct list sft_partl;
	struct list pending_streaml; /* struct pending_stream */

	struct le group_le;

	struct tmr tmr_setup;
	struct tmr tmr_conn;
	struct tmr tmr_ping;
	struct tmr tmr_streams;
	struct tmr tmr_rr;
	struct tmr tmr_fir;
	struct tmr tmr_q;

	struct worker *worker;
	struct lock *lock;

	bool issft;
	bool isprov;
	struct http_cli *http_cli;

	struct twcc twcc;

	struct {
		bool isready;
		struct turn_conn *tc;
		struct list tcl;
		char *url;
		char *dstid;
	} federate;
};

struct participant {
	struct group *group;
	struct call *call;

	uint32_t ix;
	uint32_t ssrca;
	uint32_t ssrcv;
	bool auth;
	struct list authl;

	bool remote;
	char *userid;
	char *clientid;

	struct {
		uint32_t ssrcv_hi;
		uint32_t ssrcv_lo;
	} simulcast;

	/* Smoothed audio level of a federated participant, since
	 * packets from all remote participants share the same SFT call
	 */
	uint8_t level;

	struct le le;
};

struct auth_part {
	char *userid;
	uint32_t ssrca;
	uint32_t ssrcv;
	bool auth;

	struct le le;
};

/* TURN Channels */
enum {
	TURN_CHAN_HDR_SIZE = 4,
};

struct turn_chan_hdr {
	uint16_t nr;
	uint16_t len;
};


static int alloc_call(struct call **callp, struct sft *sft,
		      const char *toolver,
		      struct zapi_ice_server *turnv, size_t turnc,
		      struct group *group,
		      const char *userid, const char *clientid,
		      const char *callid, const char *sessid,
		      bool selective_audio, bool selective_video,
		      int astreams, int vstreams,
		      bool locked);
static void deauth_call(struct call *call, bool reset_estab);

static int start_icall(struct call *call);
static int remove_participant(struct call *call, void *arg);
static int send_dce_msg(struct call *call, void *arg);
static int send_sft_msg(struct call *call, struct econn_message *msg,
			int status);
static int send_propsync(struct call *call, struct econn_props *props,
			 const char *userid, const char *clientid, bool resp);
static void sft_send_conf_part(struct group *group,
			       uint8_t *entropy, size_t entropylen,
			       bool ishost, bool resp);

static int alloc_icall(struct call *call,
		       struct zapi_ice_server *turnv, size_t turnc,
		       const char *cid,
		       bool provisional);
static void setup_timeout_handler(void *arg);
static char *make_callid(const char *convid,
			 const char *userid,
			 const char *clientid);
static void ecall_confmsg_handler(struct ecall *ecall,
				  const struct econn_message *msg,
				  void *arg);
static int ecall_propsync_handler(struct ecall *ecall,
				  struct econn_message *msg,
				  void *arg);
static void part_destructor(void *arg);

static void call_close_handler(struct call *call, bool locked);

static void tc_estab_handler(struct turn_conn *tc,
			     const struct sa *relay_addr,
			     const struct sa *mapped_addr,
			     const struct stun_msg *msg, void *arg);
static void tc_data_handler(struct turn_conn *tc, const struct sa *src,
			    struct mbuf *mb, void *arg);
static void tc_err_handler(int err, void *arg);

static void reflow_rtp_recv(struct mbuf *mb, void *arg);

static void send_rtcp_rr(struct call *call, uint32_t ssrc, uint32_t last_ntp);


static void ref_locked(void *ref)
{
	lock_write_get(g_sft->lock);
	mem_ref(ref);
	lock_rel(g_sft->lock);
	
}

static void deref_locked(void *ref)
{
	lock_write_get(g_sft->lock);
	mem_deref(ref);
	lock_rel(g_sft->lock);
	
}

struct start_fed_arg {
	struct group *group;
	struct zapi_ice_server turn;
};

static int start_federation_task(void *arg)
{
	struct start_fed_arg *f = arg;
	int err = 0;

	turnconn_alloc(&f->group->federate.tc,
		       &f->group->federate.tcl,
		       &f->turn,
		       NULL,
		       tc_estab_handler,
		       tc_data_handler,
		       tc_err_handler,
		       f->group);

	mem_deref(f);
	
	return err;
}

static void task_destructor(void *arg)
{
	struct task_arg *task = arg;

#if 0
	info("task_destructor(%p): call=%p[%u] arg=%p[%u]\n",
	     task,
	     task ? task->call : NULL, mem_nrefs(task->call),
	     task ? task->arg : NULL, mem_nrefs(task->arg));
#endif

	lock_write_get(g_sft->lock);
	mem_deref(task->call);
	mem_deref(task->arg);
	lock_rel(g_sft->lock);
}

static int task_handler(void *arg)
{
	struct task_arg *task = arg;
	struct call *call = task->call;
	int err = 0;

	(void)call;

	if (task && task->h)
		err = task->h(task->call, task->arg);

	mem_deref(task);

	
	return err;
}

static int assign_task(struct call *call, sft_task_h *taskh, void *arg, bool lock)
{
	struct task_arg *task;
	bool locked = false;
	int err = 0;

	if (lock) {
		lock_write_get(g_sft->lock);
		locked = true;
	}

	if (!call->worker) {
		if (call->group) 
			call->worker = worker_get(call->group->id);
		else
			call->worker = worker_main();
	}
	if (!call->worker) {
		err = ENOENT;
		goto out;
	}
	
	task = mem_zalloc(sizeof(*task), task_destructor);
	if (!task) {
		err = ENOMEM;
		goto out;
	}

#if 0
	info("sft: assign_task(%p): call: %p[%u]\n", task, call, mem_nrefs(call));
#endif
	task->h = taskh;
	task->call = mem_ref(call);
	task->arg = mem_ref(arg);

 out:
	if (locked)
		lock_rel(g_sft->lock);

	if (!err)
		worker_assign_task(call->worker, task_handler, task);

	return err;
}

static int append_group(struct group *group, struct call *call);

static int split_paths(char *path, char **parts, int max_parts)
{
	int i = 0;

	if (!path || !(*path))
		return -1;

	do {
		/* Move forward to after slashes */
		while (*path == '/')
			++path;

		if (*path == '\0')
			break;

		parts[i++] = path;

		path = strchr(path, '/');
		if (!path)
			break;

		*(path++) = '\0';
	}
	while (i < max_parts);

	return i;
}


static void calc_rr(struct rtcp_rr *rr, struct ssrc_stats *s)
{
	uint32_t expected;
	uint32_t expected_interval;
	uint32_t received_interval;
	int lost_interval;
	int lost;
	
	rr->last_seq = s->cycles + s->max_seq;
	expected = rr->last_seq - s->base_seq + 1;
	lost = expected - s->received;

	/* Since this signed number is carried in 24 bits, it is clamped
	 * to [-0x800000, 0x7fffff] rather than wrapping around. Loss is
	 * negative when duplicates arrive.
	 */
	if (lost > 0x7fffff)
		lost = 0x7fffff;
	else if (lost < -0x800000)
		lost = -0x800000;

	rr->lost = lost;
	
	/*
	 * The fraction of packets lost during the last reporting interval
	 * (since the previous SR or RR packet was sent) is calculated from
	 * differences in the expected and received packet counts across the
	 * interval, where expected_prior and received_prior are the values
	 * saved when the previous reception report was generated:
	 */
	expected_interval = expected - s->expected_prior;
	s->expected_prior = expected;
	received_interval = s->received - s->received_prior;
	s->received_prior = s->received;
	lost_interval = expected_interval - received_interval;
	if (expected_interval == 0 || lost_interval <= 0)
		rr->fraction = 0;
	else
		rr->fraction = (lost_interval << 8) / expected_interval;

	rr->jitter = s->jitter;
}

static struct group *find_group(struct sft *sft, const char *groupid)
{
	struct group *group;

	lock_write_get(sft->lock);
	group = dict_lookup(sft->groups, groupid);
	if (!group) {
		warning("find_group: no group for groupid: %s\n", groupid);
		goto out;
	}

	mem_ref(group);

 out:
	lock_rel(sft->lock);

	return group;
}
	
static struct call *find_call(struct sft *sft, const char *callid)
{
	struct call *call;

	lock_write_get(sft->lock);
	call = (struct call *)dict_lookup(sft->calls, callid);
	if (!call) {
		warning("find_call: no call for callid: %s found\n", callid);
		goto out;
	}
	call = mem_ref(call);
	
 out:
	lock_rel(sft->lock);

	return call;
}

static void rtp_stream_destroy(struct rtp_stream *rs, int ssrcc)
{
	int i;

	for (i = 0; i < ssrcc; ++i) {
		list_flush(&(rs[i].rtx.l));
	}

	mem_deref(rs);
}

static void rtp_stream_create(struct call *call,
			      uint32_t *ssrcv,
			      uint32_t *rtx_ssrcv,
			      int ssrcc,
			      enum rtp_stream_type rst)
{
	struct rtp_stream *rs;
	int i;

	rs = mem_zalloc(ssrcc * sizeof(*rs), NULL);
	if (!rs)
		ssrcc = 0;

	for (i = 0; i < ssrcc; ++i) {

		rs[i].level = AUDIO_LEVEL_ABS_SILENCE;
		rs[i].type = rst;
		rs[i].ssrc = ssrcv[i];

		list_init(&rs[i].rtx.l);
		rs[i].rtx.seq = rand_u16();
		if (rtx_ssrcv) {
			rs[i].rtx.ssrc = rtx_ssrcv[i];
		}
	}

	switch(rst) {
	case RTP_STREAM_TYPE_AUDIO:
		rtp_stream_destroy(call->audio.rtps.v,
				   call->audio.rtps.c);
		call->audio.rtps.v = rs;
		call->audio.rtps.c = ssrcc;
		break;

	case RTP_STREAM_TYPE_VIDEO:
		rtp_stream_destroy(call->video.rtps.v,
				   call->video.rtps.c);
		call->video.rtps.v = rs;
		call->video.rtps.c = ssrcc;
		break;

	default:
		break;
	}
}


static void reflow_alloc_handler(struct mediaflow *mf, void *arg)
{
	struct call *call = arg;
	struct worker *w;
	int err = 0;

	call->mf = mf;

	info("reflow_alloc_handler(%p): assrcc: %d vssrcc: %d\n",
	     mf, call->audio.ssrcc, call->video.ssrcc);

	err = mediaflow_assign_streams(mf,
				       &call->audio.ssrcv,
				       call->audio.ssrcc,
				       &call->video.ssrcv,
				       &call->video.rtx_ssrcv,
				       call->video.ssrcc);
	if (err)
		warning("reflow_alloc_handler: failed to assign streams: %m\n", err);

	if (call->audio.ssrcc) {
		rtp_stream_create(call,
				  call->audio.ssrcv,
				  NULL,
				  call->audio.ssrcc,
				  RTP_STREAM_TYPE_AUDIO);
	}
	if (call->video.ssrcc) {
		rtp_stream_create(call,
				  call->video.ssrcv,
				  call->video.rtx_ssrcv,
				  call->video.ssrcc,
				  RTP_STREAM_TYPE_VIDEO);
	}

	w = NULL;
	if (call->worker)
		w = call->worker;
	else {
		if (call->group) {
			w = worker_get(call->group->id);
		}
		else {
			w = worker_main();
		}
		call->worker = w;
	}

	info("reflow_alloc_handler: call(%p)->flow(%p) worker=%p\n",
	     call, mf, w);

	if (w)
		mediaflow_assign_worker(mf, w);
	else {
		error("reflow_alloc_handler: call(%p) has no worker\n", call);
	}
}

static void reflow_close_handler(struct mediaflow *mf, void *arg)
{
	struct call *call = arg;

	info("reflow_close_handler: call(%p)->mf(%p) mf: %p\n", call, call->mf, mf);
	lock_write_get(call->lock);
	if (mf == call->mf)
		call->mf = NULL;
	lock_rel(call->lock);
}

static void reflow_version_handler(struct ver_elem *vel, void *arg)
{
	struct call *call = arg;

	if (call->issft) {
		vel->major = SFT_VERSION_MARK; /* indicate SFT */
		vel->minor = 0;
	}
	else {
		*vel = call->ver;
	}
}


static void reflow_dc_recv(struct mbuf *mb, void *arg)
{
	struct call *call = arg;

	(void)call;
	SFTLOG(LOG_LEVEL_INFO, "dc packet: %zu bytes\n", call, mbuf_get_left(mb));
}

static void init_seq(struct ssrc_stats *s, uint16_t seq)
{
	s->base_seq = seq;
	s->max_seq = seq;
	s->bad_seq = RTP_SEQ_MOD + 1;   /* so seq == bad_seq is false */
	s->cycles = 0;
	s->received = 0;
	s->received_prior = 0;
	s->expected_prior = 0;
}

static void update_seq(struct ssrc_stats *s, uint16_t seq)
{
	uint16_t d = seq - s->max_seq;

       /*
        * Source is not valid until MIN_SEQUENTIAL packets with
        * sequential sequence numbers have been received.
        */
       if (s->probation) {
	       /* packet is in sequence */
	       if (seq == s->max_seq + 1) {
		       s->probation--;
		       s->max_seq = seq;
		       if (s->probation == 0) {
			       init_seq(s, seq);
			       s->received++;
			       return;
		       }
	       }
	       else {
		       s->probation = SSRC_MIN_SEQUENTIAL - 1;
		       s->max_seq = seq;
	       }
	       return;
       }
       else if (d < SSRC_MAX_DROPOUT) {
	       /* in order, with permissible gap */
	       if (seq < s->max_seq) {
		       /*
			* Sequence number wrapped - count another 64K cycle.
			*/
		       s->cycles += RTP_SEQ_MOD;
	       }
	       s->max_seq = seq;
       }
       else if (d <= RTP_SEQ_MOD - SSRC_MAX_MISORDER) {
	       /* the sequence number made a very large jump */
	       if (seq == s->bad_seq) {
		       /*
			* Two sequential packets -- assume that the other side
			* restarted without telling us so just re-sync
			* (i.e., pretend this was the first packet).
			*/
		       init_seq(s, seq);
	       }
	       else {
		       s->bad_seq = (seq + 1) & (RTP_SEQ_MOD-1);
		       return;
	       }
       }
       else {
	       /* duplicate or reordered packet */
       }
       
       s->received++;
}	

static int calc_arrival(struct ssrc_stats *s, uint64_t now)
{
	int d = (int)(now - s->first_ts);

	return d * s->freq_ms + s->first_rtp_ts;
}

static void update_jitter(struct ssrc_stats *s, uint32_t ts, uint64_t now)
{
	int arrival = calc_arrival(s, now);
	int transit = arrival - ts;
	int d = transit - s->transit;
	
	s->transit = transit;
	if (d < 0)
		d = -d;
	s->jitter += (1.0/16.0) * ((double)d - s->jitter);	
}

#if 0
static int ssrc_stats_debug(struct re_printf *pf, const struct ssrc_stats *s)
{
	int err;
	
	err = re_hprintf(pf, "isset=%d ", s->isset);
	err = re_hprintf(pf, "freq_ms=%d ", s->freq_ms);
	err = re_hprintf(pf, "cycles=%08x ", s->cycles);
	err = re_hprintf(pf, "received=%d ", s->received);
	err = re_hprintf(pf, "rprior=%d ", s->received_prior);
	err = re_hprintf(pf, "eprior=%d ", s->expected_prior);
	err = re_hprintf(pf, "max_seq=%d ", s->max_seq);
	err = re_hprintf(pf, "base_seq=%d ", s->base_seq);
	err = re_hprintf(pf, "bad_seq=%d ", s->bad_seq);
	err = re_hprintf(pf, "transit=%d ", s->transit);

	return err;
}
#endif


static void update_ssrc_stats(struct ssrc_stats *s, struct rtp_header *rtp,
			      uint64_t now)
{
	if (!s->isset) {
		s->first_ts = now;
		s->first_rtp_ts = rtp->ts;
		init_seq(s, rtp->seq);
		s->max_seq = rtp->seq - 1;
		s->probation = SSRC_MIN_SEQUENTIAL;
		s->isset = true;
		return;
	}

	update_seq(s, rtp->seq);
	update_jitter(s, rtp->ts, now);
}

static struct participant *call2part(struct call *call, const char *userid, const char *clientid)
{
	struct participant *part;
	bool found = false;
	struct le *le;

	if (!call)
		return NULL;

	for(le = call->partl.head; !found && le; le = le->next) {
		struct call *pcall;

		part = le->data;
		pcall = part ? part->call : NULL;		

		found = pcall
		     && streq(pcall->userid, userid)
		     && streq(pcall->clientid, clientid);
	}
	return found ? part : NULL;
}

#if USE_TWCC
/** Is x less than y? */
static inline bool seq_less(uint16_t x, uint16_t y)
{
	return ((int16_t)(x - y)) < 0;
}

static void add_twcc_pkt(struct twcc *twcc, struct transpkt *tp)
{
	bool found = false;
	struct le *le;

	for (le = twcc->pktl.head; le; le = le->next) {
		struct transpkt *p = le->data;

		if (tp->seqno == p->seqno) {
			/* Duplicate: would shift all following statuses */
			mem_deref(tp);
			return;
		}

		found = seq_less(tp->seqno, p->seqno);
		if (found)
			break;
	}
	if (found)
		list_insert_before(&twcc->pktl, le, &tp->le, tp);
	else
		list_append(&twcc->pktl, &tp->le, tp);
}
#endif

static void vel_destructor(void *arg)
{
	struct ver_elem *vel = arg;

	(void)vel;
}

#if USE_TWCC

static void transpkt_destructor(void *arg)
{
	(void)arg;
}

static int twcc_encode_handler(struct mbuf *mb, void *arg)
{
	struct twcc *twcc = arg;
	struct le *le;
	uint16_t seqno;
	uint32_t refcnt;
	uint32_t refts;
	uint64_t prevts;
	uint64_t basets;

	/*
	  0                   1                   2                   3
	  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
	  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	  |V=2|P|  FMT=15 |    PT=205     |           length              |
	  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	  |                     SSRC of packet sender                     |
	  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	  |                      SSRC of media source                     |
	  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	  |      base sequence number     |      packet status count      |
	  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	  |                 reference time                | fb pkt. count |
	  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	  |          packet chunk         |         packet chunk          |
	  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	  .                                                               .
	  .                                                               .
	  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	  |         packet chunk          |  recv delta   |  recv delta   |
	  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	  .                                                               .
	  .                                                               .
	  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	  |           recv delta          |  recv delta   | zero padding  |
	  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	*/

	seqno = (uint16_t)twcc->seqno;
	mbuf_write_u16(mb, htons(seqno));

	le = twcc->pktl.head;
	while(le) {
		struct transpkt *tp = le->data;
		struct le *cur_le;
		
		cur_le = le;
		le = le->next;
		while(seq_less(seqno, tp->seqno)) {
			struct transpkt *p;
			p = mem_zalloc(sizeof(*p), transpkt_destructor);
			p->seqno = seqno;
			list_insert_before(&twcc->pktl, cur_le, &p->le, p);
			++seqno;
		}
		seqno = tp->seqno + 1;
	}
	twcc->seqno = seqno;
	
	mbuf_write_u16(mb, htons((uint16_t)list_count(&twcc->pktl)));

	/* Reference time is in multiples of 64ms, and the receiver
	 * reconstructs arrival times relative to the *quantized*
	 * reference time. The deltas must therefore be computed from
	 * the quantized value too, otherwise every feedback carries a
	 * (refts % 64) ms error which shows up as delay variation.
	 */
	basets = twcc->refts - (twcc->refts % 64);
	refts = (uint32_t)((basets / 64) & 0xffffffLL);
	refcnt = (refts << 8) | (uint8_t)twcc->fbcnt;

	mbuf_write_u32(mb, htonl(refcnt));

	/* Use status chunk 
	   0                   1
	   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5
	   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	   |T|S|       symbol list         |
	   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	   T: Always 1 for status chunk
	   S: 0 for 1-bit format 1 for 2-bit format
	*/
	le = twcc->pktl.head;
	while(le) {
		//uint16_t p = 0x8000;
		uint16_t p = 0xC000;
		int i = 0;

#if 0
		while(i < 15 && le) {
			struct transpkt *tp = le->data;

			if (tp->ts) {
				p = p | (0x1 << (14 - i));
			}
			++i;
			le = le->next;
		}
#endif
		while(i < 7 && le) {
                        struct transpkt *tp = le->data;
 
                        if (tp->ts) {
				p = p | (0x2 << (13 - i*2 - 1));
			}
				
			++i;
			le = le->next;
		}

		mbuf_write_u16(mb, htons(p));
	}

	// Add delta
	prevts = basets;
	LIST_FOREACH(&twcc->pktl, le) {
		struct transpkt *tp = le->data;

		if (tp->ts) {
			int64_t delta = tp->ts - prevts;
			//uint8_t delta8;
			uint16_t delta16;

#if DEBUG_TWCC
			info("twcc(%u): S=%d refcnt=%llu ts=%llu D=%lldms\n",
			     twcc->rssrc, tp->seqno, refcnt, tp->ts, delta);
#endif
			delta *= 4; /* small delta in 250us */

			//delta8 = delta & 0xFF;
			delta16 = delta & 0xFFFFLL;
			
			mbuf_write_u16(mb, htons(delta16));
			//mbuf_write_u8(mb, delta8);

			prevts = tp->ts;
		}
	}

	return 0;
}
#endif

#if USE_RTX
static int gnack_encode_handler(struct mbuf *mb, struct nack_entry *ne)
{
	uint16_t seq = ne->seq;
	uint16_t blm = 0;
	int i;

	for (i = 0; i < ne->nlost - 1; ++i) {
		blm = blm | (1 << i);
	}

	mbuf_write_u16(mb, htons(seq));
	mbuf_write_u16(mb, htons(blm));

	return 0;
}

static void send_gnack(struct call *call, struct nack_entry *ne)
{
	struct mbuf *mb;
	int err;

	mb = mbuf_alloc(1024);
	if (!mb)
		return;
	
	err = rtcp_encode(mb,
			  RTCP_RTPFB,
			  1,
			  call->video.hi.ssrc,
			  ne->ssrc,
			  gnack_encode_handler,
			  ne);

	mediaflow_send_rtcp(call->mf, mb->buf, mb->end);

	mem_deref(mb);
}
#endif

#if 0
static void rr_handler(void *arg)
{
	struct call *call = arg;

	send_rtcp_rr(call, true);
}
#endif


static void send_rtcp_rr(struct call *call, uint32_t ssrc, uint32_t last_ntp)
{
	struct mbuf *mb;
	uint32_t lssrc;
	struct ssrc_stats *stats = NULL;
	struct rtcp_rr rr;
	bool is_audio = false;

	if (call->audio.ssrc == 0 && call->video.hi.ssrc == 0 && call->video.lo.ssrc == 0) {
		warning("send_rtcp_rr: call(%p): no ssrc set\n", call);
		return;
	}

	if (call->audio.ssrc && ssrc == call->audio.ssrc) {
		stats = &call->audio.stats;

		is_audio = true;
	}
	else if (call->video.hi.ssrc && ssrc == call->video.hi.ssrc) {
		stats = &call->video.hi.stats;
	}
	else if (call->video.lo.ssrc && ssrc == call->video.lo.ssrc) {
		stats = &call->video.lo.stats;
	}
	if (!stats) {
		warning("send_rtcp_rr: call(%p): no stats\n", call);
		return;
	}

	lssrc = mediaflow_get_ssrc(call->mf, is_audio ? "audio" : "video", true);
		
	mb = mbuf_alloc(1024);
	if (!mb)
		return;

	calc_rr(&rr, stats);
	rr.ssrc = ssrc;
	rr.lsr = last_ntp;
	rr.dlsr = 0;

	debug("RR_TX call(%p): kind=%s lssrc=%u ssrc=%u last_ntp=%08x "
	      "last_seq=%u fraction=%u lost=%d jitter=%u\n",
	      call, is_audio ? "audio" : "video", lssrc, ssrc, last_ntp,
	      rr.last_seq, (unsigned)rr.fraction, (int)rr.lost, rr.jitter);
	
	(void)rtcp_encode(mb,
			  RTCP_RR,
			  1,
			  lssrc,
			  rtcp_rr_encode,
			  &rr);

	mediaflow_send_rtcp(call->mf, mb->buf, mb->end);

	mem_deref(mb);
}

#if USE_REMB
static int remb_encode_handler(struct mbuf *mb, void *arg)
{
	struct call *call = arg;

   /*
    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |V=2|P| FMT=15  |   PT=206      |             length            |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                  SSRC of packet sender                        |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                  SSRC of media source                         |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |  Unique identifier 'R' 'E' 'M' 'B'                            |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |  Num SSRC     | BR Exp    |  BR Mantissa                      |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |   SSRC feedback                                               |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |  ...                                                          |
   */
	/* REMB */
	mbuf_write_u8(mb, 'R');
	mbuf_write_u8(mb, 'E');
	mbuf_write_u8(mb, 'M');
	mbuf_write_u8(mb, 'B');

	/* 2 ssrcs with 1000kbit bandwidth */
	mbuf_write_u32(mb, htonl(0x0271312d));
	mbuf_write_u32(mb, htonl(call->twcc.rssrc));

	return 0;
}

static void remb_handler(void *arg)
{
	struct call *call = arg;
	struct mbuf *mb = NULL;
	int err;

	mb = mbuf_alloc(256);
	if (!mb) {
		SFTLOG(LOG_LEVEL_WARN, "remb_handler mbuf failed\n", call);
		goto out;
	}


	err = rtcp_encode(mb, RTCP_PSFB, RTCP_RTPFB_REMB,
			  call->twcc.lssrc,
			  0,
			  remb_encode_handler, call);
	if (err) {
		warning("remb_handler: RTCP-encode failed: %m\n", err);
		goto out;
	}

	//re_printf("mbuf(%d): %w\n", (int)mb->end, mb->buf, mb->end);

	if (call->mf)
		mediaflow_send_rtcp(call->mf, mb->buf, mb->end);

 out:
	mem_deref(mb);
	tmr_start(&call->twcc.tmr, TIMEOUT_FB, remb_handler, call);
}
#endif


#if USE_TWCC
static void twcc_handler(void *arg)	
{
	struct twcc_arg *ta = (struct twcc_arg *)arg;
	struct call *call = ta->call;
	struct twcc *twcc = ta->twcc;
	struct mbuf *mb = NULL;
	uint32_t lssrc;
	int err;

	lock_write_get(twcc->lock);

	twcc->now = tmr_jiffies();

	if (list_count(&twcc->pktl) == 0) {
		//SFTLOG(LOG_LEVEL_WARN, "no twcc packets\n", call);
		goto out;
	}
	
	mb = mbuf_alloc(256);
	if (!mb) {
		SFTLOG(LOG_LEVEL_WARN, "twcc buf failed\n", call);
		goto out;
	}

	if (!ta->rssrc) {
		if (call->video.lo.ssrc) {
			ta->rssrc = call->video.lo.ssrc;
			info("twcc_handler(%p): assigning rid-lo as source: %u\n", call, ta->rssrc);
		}
		else if (call->video.hi.ssrc) {
			ta->rssrc = call->video.hi.ssrc;
			info("twcc_handler(%p): assigning rid-ho as source: %u\n", call, ta->rssrc);
		}
		else {
			ta->rssrc = call->audio.ssrc;
			info("twcc_handler(%p): assigning audio as source: %u\n", call, ta->rssrc);
		}
	}
	
	if (!ta->rssrc) {
		warning("twcc_handler(%p): no valid ssrc yet\n", call);
		goto out;
	}

	lssrc = mediaflow_get_ssrc(call->mf, "audio", true);
	err = rtcp_encode(mb, RTCP_RTPFB, RTCP_RTPFB_TRANS_CC,
			  lssrc,
			  ta->rssrc,
			  twcc_encode_handler, twcc);
	if (err) {
		warning("twcc: RTCP-encode failed: %m\n", err);
		goto out;
	}

	
	if (call->mf)
		mediaflow_send_rtcp(call->mf, mb->buf, mb->end);

	twcc->fbcnt++;

 out:
	list_flush(&twcc->pktl);
	/* Advance the reference time even if nothing was sent, so the
	 * first delta of the next feedback always fits in 16 bits
	 * (+/-8.19s), regardless of how long the sender was idle.
	 */
	twcc->refts = twcc->now;

	mem_deref(mb);
	if (twcc->running)
		tmr_start(&twcc->tmr, TIMEOUT_TWCC, twcc_handler, ta);
	lock_rel(twcc->lock);
}


static void update_twcc(struct twcc *twcc,
			uint64_t ts,
			int wseq)
{
	struct transpkt *tp;
	int16_t diff;

	lock_write_get(twcc->lock);
	if (!twcc->running)
		goto out;

	if (twcc->refts == 0)
		twcc->refts = ts;

	if (twcc->seqno == -1)
		twcc->seqno = wseq;

	diff = (int16_t)((uint16_t)wseq - (uint16_t)twcc->seqno);
	if (diff > TWCC_MAX_SEQ_GAP || diff < -TWCC_MAX_SEQ_GAP) {
		int16_t rdiff = (int16_t)((uint16_t)wseq
					  - (uint16_t)twcc->resync_seq);

		/* Sender restarted its sequence, or a very long outage:
		 * resync rather than reporting thousands of lost packets
		 * (oversized feedback) or ignoring everything that
		 * follows. Require two consecutive far-away packets so
		 * that a single stray packet does not cause a resync;
		 * a duplicate of the stray packet does not count.
		 */
		if (twcc->resync_seq < 0 || rdiff == 0
		    || rdiff > TWCC_MAX_SEQ_GAP
		    || rdiff < -TWCC_MAX_SEQ_GAP) {
			twcc->resync_seq = (uint16_t)wseq;
			goto out;
		}
		info("twcc(%p): seq jump %u -> %d, resyncing\n",
		     twcc, (unsigned)(uint16_t)twcc->seqno, wseq);
		list_flush(&twcc->pktl);
		twcc->seqno = wseq;
		twcc->resync_seq = -1;
	}
	else if (diff < 0) {
		twcc->resync_seq = -1;
		/* Already covered by a previous feedback (reported as
		 * lost); adding it would make the base seqno go backwards
		 * and misalign every status/delta in the next feedback.
		 */
		goto out;
	}
	else {
		twcc->resync_seq = -1;
	}

	tp = mem_zalloc(sizeof(*tp), transpkt_destructor);
	tp->seqno = wseq;
	tp->ts = ts;

	add_twcc_pkt(twcc, tp);

 out:
	lock_rel(twcc->lock);
}

#endif

static bool ssrc_isauth(struct participant *part, uint32_t ssrc)
{
	bool found = false;
	struct le *le;

	if (!ssrc)
		return false;
	
	for(le = part->authl.head; !found && le; le = le->next) {
		struct auth_part *aup = le->data;

		if (aup->ssrca && ssrc == aup->ssrca)
			found = aup->auth;
		else if (aup->ssrcv && ssrc == aup->ssrcv)
			found = aup->auth;
	}

	return found;
}

static struct participant *ssrc2part(struct list *partl, bool issft, uint32_t ssrc)
{
	struct le *le;
	bool found = false;
	struct participant *p = NULL;

	le = partl->head;
	while(le && !found) {
		p = le->data;
		le = le->next;

		found = ssrc == p->ssrca
		     || ssrc == p->ssrcv
		     || ssrc == p->simulcast.ssrcv_hi
		     || ssrc == p->simulcast.ssrcv_lo;
	}

	return found ? p : NULL;
}

static const char *ssrc2userid(struct list *partl, bool issft, uint32_t ssrc)
{
	const char *userid = NULL;
	struct le *le;
	bool found = false;

	if (issft) {
		struct participant *p = ssrc2part(partl, issft, ssrc);

		return p ? p->userid : NULL;
	}

	le = partl->head;
	while(le && !found) {
		struct participant *p = le->data;
		struct le *ale = p->authl.head;

		le = le->next;

		while(ale && !found) {
			struct auth_part *aup = ale->data;

			ale = ale->next;

			found = ssrc == aup->ssrca
			     || ssrc == aup->ssrcv;
			if (found)
				userid = aup->userid;
		}
	}

	return userid;
}


#if USE_RTX
static struct rtp_stream *video_rtx_find(struct call *call, uint32_t ssrc)
{
	struct rtp_stream *rs = NULL;
	bool found = false;
	int i;

	for(i = 0; i < call->video.rtps.c && !found; ++i) {
		rs = &call->video.rtps.v[i];
		found = ssrc == rs->ssrc;
	}

	return found ? rs : NULL;
}
#endif

static struct rtp_stream *video_stream_find(struct call *fcall,
					    struct call *call,
					    uint32_t ssrc)
{
	struct rtp_stream *rs = NULL;
	struct video_stream *vs;
	bool found = false;
	struct le *le;
	const char *userid;

	/* An unknown source (e.g. a federated participant whose video
	 * ssrcs we have not received yet) has ssrc 0. It must not match
	 * the streams whose ssrc has not been learnt yet (also 0), or its
	 * packets get mixed into another user's stream.
	 */
	if (!ssrc)
		return NULL;

	lock_write_get(call->lock);

	for(le = call->video.select.streaml.head; !found && le; le = le->next) {
		vs = le->data;

		found = ssrc == vs->ssrc;
	}
	if (!found && fcall) {
		if (!fcall->issft) {
			userid = ssrc2userid(&fcall->partl, false, ssrc);
		}
		else {
			userid = ssrc2userid(&fcall->partl, true, ssrc);
			if (!userid) {
				userid = ssrc2userid(&fcall->sft_partl,
						     true,
						     ssrc);
			}
		}
		if (!userid) {
			warning("video_stream_find(%p): no userid "
				"for ssrc=%u\n",
				call, ssrc);

			goto out;
		}
		found = false;
		for(le = call->video.select.streaml.head;
		    !found && le;
		    le = le->next) {
			vs = le->data;
			found = streq(vs->userid, userid);
		}
	}

	
	if (found) {
		vs->ssrc = ssrc; /* save off ssrc for faster lookup */
		
		if (vs->ix < call->video.rtps.c)
			rs = &call->video.rtps.v[vs->ix];

		if (rs && rs->q != vs->q) {
			rs->change = true;
			rs->old_q = rs->q;
			rs->q = vs->q;
		}
	}
 out:
	lock_rel(call->lock);

	return rs;
}


static struct rtp_stream *rtp_stream_find(struct call *call,
					  uint32_t ssrc,
					  enum rtp_stream_type rst,
					  bool kg,
					  uint8_t level,
					  uint64_t now)
{
	struct rtp_stream *rtpsv = NULL;
	int rtpsc = 0;
	struct rtp_stream *rs;
	struct rtp_stream *free_rs = NULL;
	enum select_mode mode;
	bool found = false;
	bool uses_kg = true;
	int i;

	switch (rst) {
	case RTP_STREAM_TYPE_AUDIO:
		rtpsv = call->audio.rtps.v;
		rtpsc = call->audio.rtps.c;
		mode = SELECT_MODE_LEVEL;
		break;

	case RTP_STREAM_TYPE_VIDEO:
		uses_kg = false;
		rtpsv = call->video.rtps.v;
		rtpsc = call->video.rtps.c;
		mode = call->video.select.mode;
		break;

	default:
		break;
	}

#if 0
	info("rtp_stream_find(%p): v=%p c=%d kg=%d uses_kg=%d\n",
	     call, rtpsv, rtpsc, kg, uses_kg);
#endif
	
	/* Key generator should always be the first stream */
	if (uses_kg && kg) {
		return &rtpsv[0];
	}

	/* Are we already sending for this ssrc? 
	 * if we are; use that stream, and update its audio level.
	 */

	for(i = uses_kg ? 1 : 0; !found && i < rtpsc; i++) {
		rs = &rtpsv[i];

		found = ssrc == rs->current_ssrc;
		/* A stream is free if unassigned, or if its ssrc has
		 * not been forwarded for a while (e.g. the sender left
		 * without its stream being reset, or stopped sending)
		 */
		if (!free_rs && (0 == rs->current_ssrc
		    || now - rs->last_used > TIMEOUT_STREAM_IDLE)) {
			free_rs = rs;
		}
	}
	if (found)
		return rs;

	/* No current ssrc found, prefer a free or idle stream so that
	 * we don't evict a speaker that is still active
	 */
	if (free_rs)
		return free_rs;

	/* All streams are taken, check which stream to take over */
	switch(mode) {
	case SELECT_MODE_LEVEL: {
		struct rtp_stream *quiet_rs = NULL;

		/*
		 * NOTE: level is in -dB so lower value is HIGHER level.
		 * Take over the quietest stream, but only if we are
		 * louder by a margin, to avoid flip-flopping between
		 * speakers with similar levels.
		 */
		for(i = uses_kg ? 1 : 0; i < rtpsc; i++) {
			rs = &rtpsv[i];
			if (!quiet_rs || rs->level > quiet_rs->level)
				quiet_rs = rs;
		}
		if (quiet_rs
		    && (int)level + AUDIO_LEVEL_STEAL_MARGIN
		       < (int)quiet_rs->level) {
			return quiet_rs;
		}
	}
		break;

	default:
		break;
	}

	return NULL;
}

/* Find the stream currently forwarding ssrc, if any */
static struct rtp_stream *rtp_stream_lookup(struct call *call,
					    uint32_t ssrc,
					    enum rtp_stream_type rst)
{
	struct rtp_stream *rtpsv = NULL;
	int rtpsc = 0;
	int i;

	switch (rst) {
	case RTP_STREAM_TYPE_AUDIO:
		rtpsv = call->audio.rtps.v;
		rtpsc = call->audio.rtps.c;
		break;

	case RTP_STREAM_TYPE_VIDEO:
		rtpsv = call->video.rtps.v;
		rtpsc = call->video.rtps.c;
		break;

	default:
		break;
	}

	for (i = 0; i < rtpsc; ++i) {
		if (rtpsv[i].current_ssrc == ssrc)
			return &rtpsv[i];
	}

	return NULL;
}

static void rtp_stream_reset(struct call *call,
			     uint32_t ssrc,
			     enum rtp_stream_type rst)
{
	struct rtp_stream *rs;

	rs = rtp_stream_lookup(call, ssrc, rst);
	if (rs) {
		rs->current_ssrc = 0;
		rs->src_ssrcv = 0;
		rs->pending_ssrcv = 0;
	}
}

static void rtp_stream_update(struct rtp_stream *rs,
			      struct rtp_header *rtp,
			      uint8_t level,
			      uint64_t now)
{
	uint32_t khz;
	uint32_t max_dur;
	uint32_t def_dur;

	switch(rs->type) {
	case RTP_STREAM_TYPE_AUDIO:
		khz = RTP_KHZ_AUDIO;
		max_dur = MAX_DUR_AUDIO;
		def_dur = MAX_DUR_AUDIO;
		break;

	case RTP_STREAM_TYPE_VIDEO:
		khz = RTP_KHZ_VIDEO;
		max_dur = MAX_DUR_VIDEO;
		def_dur = DEFAULT_DUR_VIDEO;
		break;

	default:
		return;
	}

	if (rs->current_ssrc && rtp->ssrc == rs->current_ssrc) {
		int seqdiff = (int16_t)(rtp->seq - rs->last_seq);
		int tsdiff = (int32_t)(rtp->ts - rs->last_ts);

		/* Only consecutive packets tell us the duration of
		 * the previous packet. A DTX gap is also consecutive,
		 * but has a large tsdiff, so ignore those.
		 */
		if (seqdiff == 1 && tsdiff > 0 && (uint32_t)tsdiff <= max_dur) {
			rs->dur[1] = rs->dur[0];
			rs->dur[0] = (uint32_t)tsdiff;
		}

		rs->seq = (uint16_t)(rs->seq + seqdiff);
		rs->ts = (uint32_t)(rs->ts + tsdiff);
	}
	else {
		/* A new source takes over this stream. Advance the
		 * timestamp by the wall clock time since we last sent
		 * on it, so the receiver's jitter buffer does not see
		 * the packet as late. The step must be at least the
		 * duration of the last packet sent, so the timestamps
		 * do not overlap. Packet durations can change
		 * (adaptive ptime), so use the max of the last two.
		 */
		uint64_t step = 0;
		uint32_t min_step;

		min_step = max(rs->dur[0], rs->dur[1]);
		if (!min_step)
			min_step = def_dur;

		if (rs->last_used)
			step = (now - rs->last_used) * khz;
		if (step < min_step)
			step = min_step;

		rs->current_ssrc = rtp->ssrc;
		rs->seq++;
		rs->ts += (uint32_t)step;

		/* Relearn the durations from the new source */
		rs->dur[0] = 0;
		rs->dur[1] = 0;

		rs->last_active = now;
	}

	if (level < AUDIO_LEVEL_SILENCE)
		rs->last_active = now;

	rs->last_seq = rtp->seq;
	rs->last_ts = rtp->ts;

	rs->level = level;
	rs->last_used = now;
}

#if 0
static int lookup_ix(struct group *group, struct call *call)
{
	struct le *le;
	bool found = false;
	int ix = 0;

	for(le = group->calll.head; !found && le; le = le->next) {
		found = le->data == call;
		if (!found)
			ix++;
	}

	return found ? ix : 0;
}
#endif

static inline bool is_selective_stream(enum rtp_stream_type rst,
				       struct call *rcall)
{
	bool is_selective = false;

	switch(rst) {
	case RTP_STREAM_TYPE_AUDIO:
		is_selective = rcall->audio.is_selective;
		break;

	case RTP_STREAM_TYPE_VIDEO:
		is_selective = rcall->video.is_selective;
		break;

	default:
		break;
	}
	
	return is_selective;
}

#if 0
static int send_rtp(struct call *call, void *arg)
{
	struct mbuf *mb = arg;

	if (!call || !call->mf)
		return ENOSYS;
	
	mediaflow_send_rtp(call->mf, mbuf_buf(mb), mbuf_get_left(mb));

	return 0;
}
#endif

static bool exist_ssrc(struct call *call, bool ishost, uint32_t ssrc,
		       enum rtp_stream_type rst)
{
	struct le *le;
	bool found = false;

	le = ishost ? call->partl.head : call->sft_partl.head;
	while(le && !found) {
		struct participant *part = le->data;

		switch(rst) {
		case RTP_STREAM_TYPE_AUDIO:
			found = ssrc == part->ssrca;
			break;

		case RTP_STREAM_TYPE_VIDEO:
			found = ssrc == part->ssrcv
			     || ssrc == part->simulcast.ssrcv_hi
			     || ssrc == part->simulcast.ssrcv_lo;
			break;

		case RTP_STREAM_TYPE_ANY:
			found = ssrc == part->ssrca
			     || ssrc == part->ssrcv
			     || ssrc == part->simulcast.ssrcv_hi
			     || ssrc == part->simulcast.ssrcv_lo;
			break;

		default:
			break;
		}
		le = le->next;
	}

	return found;
}

static int tc_send(struct turn_conn *tc,
		   struct sa *dst, uint16_t cid,
		   uint8_t *data, size_t len)
{
	struct mbuf *mb = NULL;
	size_t hdr_len;
	int err = 0;
	
	if (!sa_isset(dst, SA_ALL)) {
		err = EINVAL;
		goto out;
	}

	hdr_len = cid ? 4 : 0;
	
	mb = mbuf_alloc(len + TURN_HEADROOM + hdr_len);
	if (!mb)
		goto out;
	
	mb->pos = TURN_HEADROOM;
	if (hdr_len > 0) {
		mbuf_write_u16(mb, htons(cid));
		mbuf_write_u16(mb, htons(len));
	}
	mbuf_write_mem(mb, data, len);
	mb->pos = TURN_HEADROOM;

#if DEBUG_PACKET
	info("tc_send(%p): sending %zu bytes to: %J(cid=%u)\n",
	     tc, len, dst, cid);
#endif
	//err = udp_send_anon(&dst, &mb);
	err = turnconn_send(tc, dst, mb);
	if (err) {
		info("tc_send: sending to: %J(cid=%u) failed: %m\n",
		     dst, cid, err);
		goto out;
	}

 out:
	mem_deref(mb);

	return err;
}


#if USE_RTX
static void jbuf_lost_handler(uint32_t ssrc, uint16_t seq, int nlost, void *arg)
{
	struct call *call = arg;
	struct nack_entry ne;

	info("jbuf_lost_handler(%p): ssrc: %u seq=%u lost=%d\n",
	     call, ssrc, seq, nlost);
	
	ne.ssrc = ssrc;
	ne.seq = seq;
	ne.nlost = nlost;
	
	send_gnack(call, &ne);
}
#endif

/* Move a simulcast layer (rid) of our client to a new ssrc */
static void assign_rid_ssrc(struct call *call, const char *rid,
			    uint32_t *pssrc, struct dep_desc **pdd,
			    uint32_t ssrc, struct dep_desc *dd)
{
	info("call(%p): assigning ssrc=%u to rid-%s (was %u)\n",
	     call, ssrc, streq(rid, RID_HI) ? "hi" : "lo", *pssrc);

	if (0 == call->twcc.rssrc || *pssrc == call->twcc.rssrc)
		call->twcc.rssrc = ssrc;

	*pssrc = ssrc;

	/* The dd structure of the old ssrc doesn't apply any more */
	mem_deref(*pdd);
	*pdd = mem_ref(dd);
}

static void process_dd(struct call *call,
		       struct dep_desc **dd,
		       struct dep_desc_frame **frame,
		       uint8_t *buf, size_t sz)
{
	int err;
	
	err = dep_desc_read(dd, frame, buf, sz);
	if (err) {
		warning("call(%p): failed to read dd\n", call);
	}
}

static void append_stream_info(struct econn_message *msg,
			       const char *userid, const char *clientid,
			       uint32_t hi, uint32_t lo)
{
	struct econn_stream_info *sinfo;

	sinfo = mem_zalloc(sizeof(*sinfo), NULL);
	if (!sinfo) {
		warning("append_stream_info: cannot allocate sinfo\n");
		return;
	}
	str_ncpy(sinfo->userid, userid, ARRAY_SIZE(sinfo->userid));
	sinfo->quality = 0;
	str_ncpy(sinfo->ssrcv.clientid, clientid,
		 sizeof(sinfo->ssrcv.clientid));
	sinfo->ssrcv.hi = hi;
	sinfo->ssrcv.lo = lo;

	list_append(&msg->u.confstreams.streaml, &sinfo->le, sinfo);
}

static void append_stream(struct econn_message *msg, struct call *call)
{
	append_stream_info(msg, call->userid, call->clientid,
			   call->video.hi.ssrc, call->video.lo.ssrc);
}

static void sft_send_propsyncs(struct call *call)
{
	struct le *le;

	if (!call || !call->group)
		return;

	LIST_FOREACH(&call->group->calll, le) {
		struct call *gc = le->data;

		if (!gc->issft) {
			send_propsync(call, gc->props,
				      gc->userid, gc->clientid, true);
		}
	}
}

/* Send a CONF_STREAMS message to another SFT */
static int send_streams_to_sft(struct call *rcall, struct econn_message *msg)
{
	char *mstr = NULL;
	int err = 0;

	str_ncpy(msg->dest_userid, rcall->federate.dstid,
		 ARRAY_SIZE(msg->dest_userid));

	if (rcall->dc_estab) {
		err = send_dce_msg(rcall, msg);
	}
	else if (rcall->sft_cid) {
		err = econn_message_encode(&mstr, msg);
		if (!err) {
			tc_send(rcall->federate.tc,
				&rcall->sft_tuple, rcall->sft_cid,
				(uint8_t *)mstr, str_len(mstr));
		}
	}
	else {
		err = ENOTCONN;
	}

	if (err) {
		warning("send_streams_to_sft(%p): failed: %m\n", rcall, err);
	}

	mem_deref(mstr);

	return err;
}

/* Can we send a message to this SFT call? A non-host SFT federating
 * over TURN keeps its SFT call provisional (isprov) for the whole call,
 * since there is neither an HTTP response nor a datachannel to
 * promote it, so isprov must not be used for this.
 */
static bool sft_call_reachable(const struct call *call)
{
	return call->issft && (call->dc_estab || call->sft_cid);
}

/* Send a CONF_STREAMS message to every SFT in the group, except
 * exclude (normally the SFT the information came from).
 */
static void send_streams_to_sfts(struct group *group,
				 struct call *exclude,
				 struct econn_message *msg)
{
	struct call **sftv = NULL;
	size_t sftc = 0;
	size_t n = 0;
	size_t i;
	struct le *le;

	if (!group)
		return;

	/* Collect the SFT calls under the lock, send outside of it */
	lock_write_get(g_sft->lock);
	LIST_FOREACH(&group->calll, le) {
		struct call *gc = le->data;

		if (gc && sft_call_reachable(gc) && gc != exclude)
			++sftc;
	}
	if (sftc)
		sftv = mem_zalloc(sftc * sizeof(*sftv), NULL);
	if (sftv) {
		LIST_FOREACH(&group->calll, le) {
			struct call *gc = le->data;

			if (n < sftc && gc && sft_call_reachable(gc)
			    && gc != exclude) {
				sftv[n++] = mem_ref(gc);
			}
		}
	}
	lock_rel(g_sft->lock);

	for (i = 0; i < n; ++i) {
		send_streams_to_sft(sftv[i], msg);
		mem_deref(sftv[i]);
	}
	mem_deref(sftv);
}

/* Send the video ssrcs of every participant we know about to the
 * SFT call. These are our own clients, and, if we are the host SFT,
 * also the participants behind the other federated SFTs, since we
 * are the only one connected to all of them.
 */
static void sft_send_conf_streams(struct call *call)
{
	struct econn_message *msg = NULL;
	struct group *group = NULL;
	struct le *le;

	if (!call)
		return;

	group = call->group;
	if (!group) {
		warning("sft_send_confstreams(%p): no group for call\n", call);
		return;
	}

	msg = econn_message_alloc();
	if (!msg) {
		warning("sft_send_confstreams(%p): no message\n", call);
		goto out;
	}
	econn_message_init(msg, ECONN_CONF_STREAMS, group->id);
	msg->resp = true;

	lock_write_get(g_sft->lock);
	LIST_FOREACH(&group->calll, le) {
		struct call *gc = le->data;
		struct le *ple;

		if (!gc)
			continue;

		if (!gc->issft) {
			/* Nothing to tell before the ssrcs are learnt */
			if (gc->video.hi.ssrc || gc->video.lo.ssrc)
				append_stream(msg, gc);
			continue;
		}

		if (!group->sft.ishost || gc == call)
			continue;

		LIST_FOREACH(&gc->partl, ple) {
			struct participant *rpart = ple->data;

			/* Only the participants behind the other SFT */
			if (!rpart || rpart->call || !rpart->userid)
				continue;
			if (!rpart->simulcast.ssrcv_hi
			    && !rpart->simulcast.ssrcv_lo)
				continue;

			append_stream_info(msg, rpart->userid,
					   rpart->clientid ? rpart->clientid
							   : "_",
					   rpart->simulcast.ssrcv_hi,
					   rpart->simulcast.ssrcv_lo);
		}
	}
	lock_rel(g_sft->lock);

	if (list_isempty(&msg->u.confstreams.streaml))
		goto out;

	/* Sent every TIMEOUT_SFT_STREAMS, the receiver logs what changes */
	debug("sft_send_confstreams(%p): sending %u streams\n",
	      call, (uint32_t)list_count(&msg->u.confstreams.streaml));

	send_streams_to_sft(call, msg);

 out:
	mem_deref(msg);
}

/* The video ssrcs of one of our clients have been learnt (or changed),
 * let every federated SFT know about them.
 */
static void ssrcv_timeout_handler(void *arg)
{
	struct call *call = arg;
	struct econn_message *msg = NULL;

	if (!call->group)
		goto out;

	msg = econn_message_alloc();
	if (!msg) {
		warning("call(%p): ssrcv_timeout_handler no message\n", call);
		goto out;
	}
	econn_message_init(msg, ECONN_CONF_STREAMS, call->group->id);
	msg->resp = true;

	append_stream(msg, call);

	info("call(%p): ssrcv_timeout: hi:%u lo:%u\n",
	     call, call->video.hi.ssrc, call->video.lo.ssrc);

	send_streams_to_sfts(call->group, NULL, msg);

 out:
	mem_deref(msg);
	mem_deref(call); /* ref taken when the timer was started */
}

/* CONF_STREAMS resync on SFT <-> SFT calls.
 *
 * Video from a federated participant is only forwarded to our clients
 * once we know both the participant (CONF_PART) and its video ssrcs
 * (CONF_STREAMS). An SFT learns the ssrcs of its own clients from
 * their first video packets and tells the other SFTs once, see
 * ssrcv_timeout_handler(). If that update was lost (it has no delivery
 * guarantee over TURN) nothing sent it again, and that video stayed
 * missing for the rest of the call.
 *
 * Each SFT now sends a full snapshot of the streams it knows of
 * (sft_send_conf_streams()) on every SFT call:
 *  - right away when the link comes up and with every CONF_PART-Req
 *    to the host, see sft_streams_start(),
 *  - and every TIMEOUT_SFT_STREAMS after that.
 * A snapshot carries the sender's current ssrcs, applying it again
 * changes nothing, and the host only relays what changed. CONF_PART
 * is not resent periodically: the host forwards it to all clients,
 * which use it for media key derivation.
 */
static void sft_streams_handler(void *arg)
{
	struct call *call = arg;

	/* Closed call, close_call() took it out of the group */
	if (!call->group || !call->group_le.list)
		return;

	if (sft_call_reachable(call))
		sft_send_conf_streams(call);

	tmr_start(&call->tmr_streams, TIMEOUT_SFT_STREAMS,
		  sft_streams_handler, call);
}

static int sft_streams_task(struct call *call, void *arg)
{
	(void)arg;

	if (!call->group || !call->group_le.list)
		return 0;

	/* (Re)start the timer to send a snapshot now, the next
	 * one follows TIMEOUT_SFT_STREAMS later
	 */
	tmr_start(&call->tmr_streams, 0, sft_streams_handler, call);

	return 0;
}

/* Send a CONF_STREAMS snapshot to this SFT call now and keep
 * resending it periodically. Runs the timer on the call's worker,
 * the callers run on different threads. May be called with
 * g_sft->lock held.
 */
static void sft_streams_start(struct call *call)
{
	int err;

	if (!call || !call->issft)
		return;

	err = assign_task(call, sft_streams_task, NULL, false);
	if (err) {
		warning("sft_streams_start(%p): assign_task failed: %m\n",
			call, err);
	}
}

/* Federated participants are identified by a per-client hash as
 * userid and "_" as clientid, treat a missing clientid the same way.
 */
static const char *pending_clientid(const char *clientid)
{
	return str_isset(clientid) ? clientid : "_";
}

static struct pending_stream *pending_stream_find(struct call *call,
						  const char *userid,
						  const char *clientid)
{
	struct le *le;

	clientid = pending_clientid(clientid);

	LIST_FOREACH(&call->pending_streaml, le) {
		struct pending_stream *ps = le->data;

		if (streq(ps->userid, userid)
		    && streq(ps->clientid, clientid))
			return ps;
	}

	return NULL;
}

/* Returns true if the pending ssrcs changed */
static bool pending_stream_set(struct call *call,
			       const char *userid, const char *clientid,
			       uint32_t hi, uint32_t lo)
{
	struct pending_stream *ps;
	bool changed = false;

	ps = pending_stream_find(call, userid, clientid);
	if (!ps) {
		ps = mem_zalloc(sizeof(*ps), NULL);
		if (!ps)
			return false;
		str_ncpy(ps->userid, userid, sizeof(ps->userid));
		str_ncpy(ps->clientid, pending_clientid(clientid),
			 sizeof(ps->clientid));
		list_append(&call->pending_streaml, &ps->le, ps);
	}
	if (hi && hi != ps->hi) {
		ps->hi = hi;
		changed = true;
	}
	if (lo && lo != ps->lo) {
		ps->lo = lo;
		changed = true;
	}

	return changed;
}

/* Apply (and drop) any ssrcs received before the participant was known */
static void pending_stream_apply(struct call *call,
				 struct participant *part)
{
	struct pending_stream *ps;

	if (!part->userid)
		return;

	ps = pending_stream_find(call, part->userid, part->clientid);
	if (!ps)
		return;

	info("pending_stream_apply(%p): part=%s.%s hi:%u lo:%u\n",
	     call, ps->userid, ps->clientid, ps->hi, ps->lo);

	if (ps->hi)
		part->simulcast.ssrcv_hi = ps->hi;
	if (ps->lo)
		part->simulcast.ssrcv_lo = ps->lo;

	list_unlink(&ps->le);
	mem_deref(ps);
}

static void send_fir(struct call *call);

static int fir_task(struct call *call, void *arg)
{
	(void)arg;

	send_fir(call);

	return 0;
}

/* Ask a source for a keyframe, rate limited per source.
 * Sent from the source call's worker, like the periodic FIR.
 */
static void request_keyframe(struct call *call, uint64_t now)
{
	/* A source behind another SFT can't be reached with a FIR from
	 * here; its own SFT sends periodic FIRs (sftd -k).
	 */
	if (call->issft)
		return;

	if (call->video.last_kf_req
	    && now - call->video.last_kf_req < KEYFRAME_REQ_INTERVAL)
		return;

	call->video.last_kf_req = now;
	assign_task(call, fir_task, NULL, false);
}

/* A video stream keeps its ssrc when a different source takes it over
 * (tile switch, a participant leaving), so the receiver keeps using
 * the same decoder. The new source's delta frames would be decoded on
 * top of the old source's reference frames: the receiver shows the
 * previous user's video, attributed to the new one, until the next
 * keyframe. So a new source only takes over a stream at a keyframe;
 * until then its packets are dropped and a keyframe is requested.
 * Returns true if the packet may be forwarded on the stream.
 */
static bool video_source_switch(struct call *call,
				struct call *rcall,
				struct rtp_stream *rs,
				uint32_t ssrcv,
				bool has_gfh,
				bool is_keyframe,
				uint64_t now)
{
	if (rs->src_ssrcv == ssrcv)
		return true;

	/* Without frame info we can't tell keyframes, don't wait */
	if (!has_gfh || is_keyframe) {
		info("video_source_switch(%p): rcall=%p stream ssrc=%u "
		     "source %u -> %u %s waited=%llums\n",
		     call, rcall, rs->ssrc, rs->src_ssrcv, ssrcv,
		     is_keyframe ? "at keyframe" : "(no frame info)",
		     rs->pending_ssrcv == ssrcv ? now - rs->pending_ts : 0);

		rs->src_ssrcv = ssrcv;
		rs->pending_ssrcv = 0;
		return true;
	}

	if (rs->pending_ssrcv != ssrcv) {
		rs->pending_ssrcv = ssrcv;
		rs->pending_ts = now;
		rs->pending_warned = false;
	}
	else if (!rs->pending_warned
		 && now - rs->pending_ts > TIMEOUT_SWITCH_WARN) {
		warning("video_source_switch(%p): rcall=%p stream ssrc=%u "
			"waiting %llums for keyframe from source %u%s\n",
			call, rcall, rs->ssrc, now - rs->pending_ts, ssrcv,
			call->issft ? " (remote)" : "");
		rs->pending_warned = true;
	}

	request_keyframe(call, now);

	return false;
}

static void process_rtp(struct call *call,
			struct rtp_header *rtp,
			struct mbuf *mb,
			size_t hdrpos)
{
	struct group *group;
	struct le *le = NULL;
	struct rtp_header rrtp;
	size_t pos;
	int rtpxlen;
	size_t hdrlen;
	struct ssrc_stats *stats = NULL;
	uint64_t now = tmr_jiffies();
	uint32_t ssrc = 0;
	uint8_t *rdata = NULL;
	size_t rlen = 0;
	bool kg = false;
	enum rtp_stream_type rst = RTP_STREAM_TYPE_NONE;
	//int s_ix;
	struct mbuf rmb;
	size_t len;
	uint8_t aulevel;
	bool have_parts = true;
	struct dep_desc_frame *dd_frame = NULL;
	char *rid = NULL;
	int err = 0;
	bool is_keyframe = false;
	bool has_gfh = false;
	struct dep_desc *dd = NULL;
	bool update_ssrcv = false;
	bool ispadding = false;
	size_t plpos;
	uint16_t wseq = 0;
	bool has_wseq = false;
	uint8_t pkt_level = AUDIO_LEVEL_ABS_SILENCE;
	bool has_level = false;
	struct participant *sft_part = NULL;
	

	group = call->group;
	//s_ix = lookup_ix(group, call);
	call->active = true;
	
	/* Clients are assumed to be alive only if they send PINGs */
	/* call->alive = true; */
	
	pos = mb->pos;
	len = mbuf_get_left(mb);
	ssrc = rtp->ssrc;

	rtpxlen = rtp->x.len * sizeof(uint32_t);
	hdrlen = hdrpos - mb->pos;
	if ((size_t)rtpxlen > hdrlen) {
		warning("process_rtp(%p): invalid extension header length\n", call);
		goto process_rtp;
	}
	mb->pos = hdrpos - rtpxlen;

#if DEBUG_PACKET
	info("RTP: %s-call(%p) len=%d hdrlen=%d m=%d ssrc=%u ts:%u seq: %d ext(%s): type=0x%04X len=%d\n",
	     call->issft ? "SFT" : "CLI", call,
	     (int)len, (int)hdrlen,
	     rtp->m, rtp->ssrc, rtp->ts, rtp->seq,
	     rtp->ext ? "yes" : "no",
	     rtp->x.type, rtpxlen);
#endif

	//info("RTP>>> %w\n", data, hdrlen + 16);
	if (rtp->x.type != 0xbede && rtp->x.type != 0x1000) {
		mbuf_advance(mb, rtpxlen);
		goto process_rtp;
	}

	/* Parse RTP extension headers (if any) */
	while(rtpxlen > 0 && mb->pos < hdrpos && mb->pos < mb->end) {
		uint8_t xid = 0;
		uint8_t xlen = 0;
		int hlen = 0;
		if (rtp->x.type == 0xbede) {
			uint8_t idlen = mbuf_read_u8(mb);
			xid = (idlen & 0xf0) >> 4;
			xlen = (idlen & 0x0f) + 1;
			hlen = sizeof(uint8_t);
		}
		else if (rtp->x.type == 0x1000) {
			xid = mbuf_read_u8(mb);
			xlen = mbuf_read_u8(mb);
			hlen = sizeof(uint16_t);
		}

		/*
		  info("RTP mpos=%d idlen=0x%02x xid=%d xlen=%d\n",
		  (int)mb.pos, idlen, xid, xlen);
		*/

		switch(xid) {
		case EXTMAP_AULEVEL:
			if (xlen == 1) {
				uint8_t a = mbuf_read_u8(mb);

				pkt_level = a & 0x7f;
				has_level = true;

				/* For SFT calls the level is smoothed
				 * per participant, see below
				 */
				if (!call->issft) {
					call->audio.level =
						audio_level_smoothen_withk(
							call->audio.level,
							(int)pkt_level,
							RTP_LEVELK);
				}
			}
			else
				mb->pos += xlen;
			break;

		case EXTMAP_VIDEO_DD: {
			struct dep_desc **pd = NULL;

			if (call->video.hi.ssrc && call->video.hi.ssrc == rtp->ssrc)
				pd = &call->video.hi.dd;
			else if (call->video.lo.ssrc && call->video.lo.ssrc == rtp->ssrc)
				pd = &call->video.lo.dd;				

			if (!pd)
				pd = &dd;

			process_dd(call, pd, &dd_frame, &mb->buf[mb->pos], xlen);
			if (dd_frame) {
#if 0
				info("call(%p): t=%d sof=%d dti.c=%d SVC [%d/%d] -> %dx%d\n",
				     call,
				     dd_frame->has_template,
				     dd_frame->sof,
				     dd_frame->dti.c,
				     dd_frame->s, dd_frame->t,
				     dd_frame->resolution.w, dd_frame->resolution.h);
#endif

				if (!is_keyframe)
					is_keyframe = dd_frame->has_template && dd_frame->sof;
			}
			dd_frame = mem_deref(dd_frame);
			mb->pos += xlen;

		}
			break;

		case EXTMAP_VIDEO_RID:
			mbuf_strdup(mb, &rid, xlen);
			break;

		case EXTMAP_VIDEO_GFH: {
			has_gfh = true;
			uint8_t gfh = mb->buf[mb->pos];

			if (!is_keyframe) {
				is_keyframe = (gfh & (GFH_MASK_SOF | GFH_MASK_DEP)) == GFH_MASK_SOF;
			}

			if (is_keyframe) {
#ifdef GFH_DEBUG				
				uint16_t frame_w = 0;
				uint16_t frame_h = 0;
				
				if (xlen >= 8)  {
					frame_w = ntohs(*(uint16_t*)((void*)&mb->buf[mb->pos + 4]));
					frame_h = ntohs(*(uint16_t*)((void*)&mb->buf[mb->pos + 6]));
				}
				info("call(%p): GFH: ssrc=%u keyframe=%d len=%d res=%dx%d\n",
				     call, ssrc, (int)is_keyframe, xlen, frame_w, frame_h);
#endif
			}
			mb->pos += xlen;
			
		}
                       break;

			
#if USE_TWCC	
		case EXTMAP_VIDEO_WSEQ:
			wseq = ntohs(mbuf_read_u16(mb));
			has_wseq = true;
			break;

#endif

		default:
			mb->pos += xlen;
			break;
		}
		/* 1- or 2-byte header */
		rtpxlen -= xlen + hlen;
	}

	
 process_rtp:

	if (rtp->pad) {
		size_t mbleft = mbuf_get_left(mb);
		size_t padlen = (size_t)mb->buf[len - 1];
		//info("call(%p): process_rtp_pad: len=%d pos=%d pad is %d bytes left=%d\n",
		//     call, (int)len, (int)mb->pos, (int)padlen, (int)mbleft);
		if (mbleft <= padlen)
			ispadding = true;
	}

	if (call->audio.ssrc && rtp->ssrc == call->audio.ssrc) {
		rst = RTP_STREAM_TYPE_AUDIO;

		stats = &call->audio.stats;
	}
	else if (!call->issft) {
		/* The rid is authoritative: a packet with a rid whose
		 * ssrc differs from the one we know (none yet, or the
		 * client restarted its sender) moves the layer to the new
		 * ssrc. Clients send the rid only in the first packets
		 * of a stream, so a learnt ssrc is never cleared without
		 * such a packet, see icall_datachan_estab_handler().
		 */
		if (rid && streq(rid, RID_HI)
		    && rtp->ssrc != call->video.hi.ssrc) {
			assign_rid_ssrc(call, RID_HI, &call->video.hi.ssrc,
					&call->video.hi.dd, rtp->ssrc, dd);
			update_ssrcv = true;
		}
		else if (rid && streq(rid, RID_LO)
			 && rtp->ssrc != call->video.lo.ssrc) {
			assign_rid_ssrc(call, RID_LO, &call->video.lo.ssrc,
					&call->video.lo.dd, rtp->ssrc, dd);
			update_ssrcv = true;
		}

		if (call->video.hi.ssrc && rtp->ssrc == call->video.hi.ssrc) {
			call->video.started = true;
			rst = RTP_STREAM_TYPE_VIDEO;
			stats = &call->video.hi.stats;
			if (!ispadding)
				call->video.hi.ts = now;
		} else if (call->video.lo.ssrc && rtp->ssrc == call->video.lo.ssrc) {
			call->video.started = true;
			rst = RTP_STREAM_TYPE_VIDEO;
			stats = &call->video.lo.stats;
		}
	}

#if USE_TWCC
	if (!call->twcc.running && !call->issft) {
		call->twcc.ta.call = call;
		call->twcc.ta.twcc = &call->twcc;
		call->twcc.ta.rssrc = 0;
		call->twcc.running = true;
		tmr_start(&call->twcc.tmr, TIMEOUT_TWCC,
			  twcc_handler, &call->twcc.ta);
	}
	if (has_wseq && !call->issft) {
		update_twcc(&call->twcc, now, wseq);
	}
#endif

	mem_deref(dd);
	
	if (call->issft) {
		bool ishost = group ? group->sft.ishost : false;
		
		if (exist_ssrc(call, ishost, rtp->ssrc,
			       RTP_STREAM_TYPE_AUDIO)) {
		    rst = RTP_STREAM_TYPE_AUDIO;
		}
		else {
			/* Assume it is video, since it can be multiple
			 * ssrcs due to simulcast
			 */
		    rst = RTP_STREAM_TYPE_VIDEO;
		}
	}

	
	if (!call->issft && stats) {
		update_ssrc_stats(stats, rtp, now);
	}

#if USE_REMB
	if (rst == RTP_STREAM_TYPE_VIDEO) {
		if (!tmr_isrunning(&twcc->tmr)) {
			tmr_start(&twcc->tmr, TIMEOUT_FB,
				  remb_handler, call);
		}
	}
#endif

	/* Don't forward packets that contain only padding */
	if (ispadding) {
		goto out;
	}
	
	/* If we are the first in the group list (aka KeyGenerator)
	 * always forward packet iregardless of audio level.
	 */
	if (group && call == list_ledata(group->calll.head)) {
		if (!call->issft)
			kg = true;
		/* continue forwarding */
	}

	if (call->issft) {
		bool ishost = group ? group->sft.ishost : false;
		struct list *partl = ishost ? &call->partl : &call->sft_partl;

		sft_part = ssrc2part(partl, call->issft, ssrc);
		if (sft_part) {
			if (rst == RTP_STREAM_TYPE_AUDIO && has_level) {
				sft_part->level =
					audio_level_smoothen_withk(
						sft_part->level,
						pkt_level,
						RTP_LEVELK);
			}
			aulevel = sft_part->level;
		}
		else {
			aulevel = rst == RTP_STREAM_TYPE_AUDIO
				? pkt_level : AUDIO_LEVEL_ABS_SILENCE;
		}
	}
	else {
		aulevel = call->audio.level;
	}

	/* make buffer that will have 1 CSRC */
	rlen = len + sizeof(uint32_t);	 		
	rdata = mem_alloc(rlen, NULL);

	/* Copy fixed part of header */
	plpos = mb->pos + sizeof(uint32_t);
	mb->pos = pos;
	err = mbuf_read_mem(mb, rdata, RTP_HEADER_SIZE);
	if (err)
		goto out;

	/* Set CC to 1 */
	rdata[0] = rdata[0] | 0x1;
	err = mbuf_read_mem(mb,
			    rdata + RTP_HEADER_SIZE + sizeof(uint32_t),
			    len - RTP_HEADER_SIZE);
	if (err)
		goto out;

	rmb.buf = rdata;
	rmb.pos = 0;
	rmb.size = rlen;
	rmb.end = rmb.size;

	err = rtp_hdr_decode(&rrtp, &rmb);
	if (err)
		goto out;

	/* Reset data to start of packet */
	mb->pos = pos;

	/* Our client's video ssrcs changed, tell all federated SFTs.
	 * A single timer for all of them: (re)starting it per SFT would
	 * replace the pending update, so only the last SFT got it.
	 * If an update is already pending, it will pick up the new
	 * ssrcs when it fires.
	 */
	if (update_ssrcv && group && !tmr_isrunning(&call->video.tmr_ssrcv)) {
		tmr_start(&call->video.tmr_ssrcv, 0,
			  ssrcv_timeout_handler, mem_ref(call));
	}

	// Send same packet to all members of this group
	have_parts = true;
	
#if DEBUG_PACKET
	info("forwarding %u RTP packet to %d parts\n",
	     ssrc, list_count(&call->partl));
#endif

	while(have_parts) {
		struct participant *part;
		struct participant *rpart;
		struct call *rcall;
		bool is_selective;

		lock_write_get(g_sft->lock);
		{
			
			if (!le)
				le = call->partl.head;
			else
				le = le->next;
			if (!le) {
				have_parts = false;
				lock_rel(g_sft->lock);
				continue;
			}
			part = le->data;
			rcall = part ? mem_ref(part->call) : NULL;
		}
		lock_rel(g_sft->lock);

		if (!part || !rcall)
			continue;

		is_selective = is_selective_stream(rst, rcall);

#if DEBUG_PACKET
		info("ssrc(%u): sel: %d aulevel: %d %s-rcall: %p[%p]\n",
		     ssrc, is_selective, aulevel,
		     rcall->issft ? "SFT" : "CLI", rcall, rcall->mf);
#endif
		/* Clamp to absoulte silence */
		if (aulevel >= AUDIO_LEVEL_SILENCE) {
			aulevel = AUDIO_LEVEL_ABS_SILENCE;
		}

		if (!call->issft && !rcall->issft) {
			/* Lookup this participant in remote list,
			 * so we are sure that both sides have
			 * authorized each other
			 */
			rpart = call2part(part->call,
					  call->userid, call->clientid);
			if (!rpart) {
				warning("part: %s.%s not found for part: "
					"%s.%s\n",
					call->userid, call->clientid,
					part->call->userid,
					part->call->clientid);

				deref_locked(rcall);
				continue;
			}

			if (!part->auth || !rpart->auth
			    || !ssrc_isauth(part, rst == RTP_STREAM_TYPE_VIDEO ? call->video.ssrc : ssrc)) {
				deref_locked(rcall);
				continue;
			}
		}

		if (!is_selective) {
#if DEBUG_PACKET			
			info("RTP_RX: to-%s non-selective: "
			     "sending rcall=%p[%p]\n",
			     rcall->issft ? "SFT" : "CLI", rcall, rcall->mf);
#endif
			if (rcall->mf) {
				mediaflow_send_rtp(rcall->mf,
						   mbuf_buf(mb), len);
			}
			else if (rcall->issft
				 && sa_isset(&rcall->sft_tuple, SA_ADDR)
				 && rcall->sft_cid) {
#if DEBUG_PACKET
				info("RTP_RX: sending to SFT-tc: "
				     "%p --> %J/%u\n",
				     rcall->federate.tc,
				     &rcall->sft_tuple,
				     rcall->sft_cid);
#endif

				tc_send(rcall->federate.tc,
					&rcall->sft_tuple, rcall->sft_cid,
					mbuf_buf(mb), len);
			}
		}
		else {
			struct rtp_stream *rs;
			bool skip = false;
			uint32_t ssrcv = 0;
			uint32_t ssrcv_hi = 0;
			uint32_t ssrcv_lo = 0;
			bool has_hi = false;
			uint64_t fdiff = 0;

			if (call->issft) {
				if (sft_part) {
					ssrcv = sft_part->ssrcv;
					ssrcv_hi = sft_part->simulcast.ssrcv_hi;
					ssrcv_lo = sft_part->simulcast.ssrcv_lo;
				}
			}
			else {
				ssrcv = call->video.ssrc;
				ssrcv_hi = call->video.hi.ssrc;
				ssrcv_lo = call->video.lo.ssrc;
				fdiff = call->screenshare ? TIMEOUT_SCREENSHARE_HI_FRAME
					                  : TIMEOUT_VIDEO_HI_FRAME;
				has_hi = (now - call->video.hi.ts) < fdiff;
			}

			/* Video whose source we cannot identify (a federated
			 * participant whose ssrcs we have not received yet)
			 * can't be attributed by the client (csrc would be 0),
			 * and must not take a stream from a known source.
			 * Raw forwarding to other SFTs above is unaffected.
			 */
			if (rst == RTP_STREAM_TYPE_VIDEO && !ssrcv) {
				deref_locked(rcall);
				continue;
			}

			if (rst == RTP_STREAM_TYPE_VIDEO
			    && rcall->video.select.mode == SELECT_MODE_LIST) {

				rs = video_stream_find(call, rcall, ssrcv);

				if (!rs) {
				        //warning("process_rtp: call(%p): no video ssrc=%u\n", call, ssrc);
				}
				else {
					enum video_stream_q q = rs->q;
					
					if (rs->change) {
						if (!has_gfh || is_keyframe) {
							q = rs->q;
							rs->change = false;
						}
						else {
							q = rs->old_q;
						}
					}

					switch (q) {
					case VIDEO_STREAM_Q_ANY:
					case VIDEO_STREAM_Q_HI:
						if (has_hi) {
							if (ssrcv_hi && ssrc != ssrcv_hi)
								skip = true;
							else {
								//info("process_rtp: rcall(%p) hi-res ssrc=%u\n", rcall, ssrc);
							}
						}
						else {
							if (ssrcv_lo && ssrc != ssrcv_lo)
								skip = true;
							else {
								info("process_rtp: rcall(%p) reverting to lo-res fdiff=%llu ssrc=%u\n",
								     rcall, fdiff, ssrc);
							}

						}
						break;

					case VIDEO_STREAM_Q_LO:
						if (ssrcv_lo && ssrc != ssrcv_lo)
							skip = true;
						break;

					}

					//info("process_rtp(%p): change=%d q=%d ssrc=%u skip=%d\n", call, rs->change, q, ssrc, skip);
				}
			}
			else if (rst == RTP_STREAM_TYPE_AUDIO && !kg
				 && aulevel >= AUDIO_LEVEL_SILENCE) {
				/* Only forward speakers: a silent source
				 * does not get a stream, and one that has
				 * been silent for longer than the hold time
				 * gives up its stream. Within the hold time
				 * keep forwarding it; its level is silence,
				 * so anyone talking can take the stream over.
				 */
				rs = rtp_stream_lookup(rcall, ssrc, rst);
				if (rs && now - rs->last_active
				          > TIMEOUT_STREAM_HOLD) {
					rs->current_ssrc = 0;
					rs = NULL;
				}
			}
			else {
				rs = rtp_stream_find(rcall, ssrc, rst,
						     kg, aulevel, now);
			}
			
			if (!rs || skip) {
				deref_locked(rcall);
				continue;
			}

			if (rst == RTP_STREAM_TYPE_VIDEO
			    && !video_source_switch(call, rcall, rs, ssrcv,
						    has_gfh, is_keyframe,
						    now)) {
				deref_locked(rcall);
				continue;
			}

			rtp_stream_update(rs, rtp, aulevel, now);
					
			/* Modify the RTP header with the
			 * RTP stream info
			 */
			rrtp.seq = rs->seq;
			rrtp.ts = rs->ts;

#if DEBUG_PACKET
			info("ssrc: %u/%08x -> %u/%08x type=%d seq=%u ts=%u\n",
			     rs->ssrc, rs->ssrc, ssrc, ssrc, rst,
			     rrtp.seq, rrtp.ts);
#endif
				
			rrtp.ssrc = rs->ssrc;
			/* Add this packet's ssrc as the
			 * contributing source
			 */
			rrtp.cc = 1;
			if (rst == RTP_STREAM_TYPE_AUDIO) {
				rrtp.csrc[0] = ssrc;
			}
			else {
				rrtp.csrc[0] = ssrcv;
			}

			rmb.pos = 0;
			err = rtp_hdr_encode(&rmb, &rrtp);
			if (err)
				continue;

			rmb.pos = 0;

#if DEBUG_PACKET
			info("RTP_RX: selective: sending rcall=%p[%p] issft:%d\n",
			     rcall, rcall->mf, rcall->issft);
#endif
			if (rcall->issft
			    && sa_isset(&rcall->sft_tuple, SA_ADDR)
			    && rcall->sft_cid) {
#if DEBUG_PACKET
				info("RTP_RX: sending to tc: %p --> %J/%u\n",
				     rcall->federate.tc, &rcall->sft_tuple, rcall->sft_cid);
#endif
				tc_send(rcall->federate.tc,
					&rcall->sft_tuple, rcall->sft_cid,
					(uint8_t *)rdata, rlen);
			}
			else if (rcall->mf) {
				if (!rcall->issft && rst == RTP_STREAM_TYPE_VIDEO) {
#if USE_RTX
					gnack_add_payload(rcall, &rs->rtx, rtp,
							  rdata, rlen, plpos - pos);
#else
					(void)plpos;
#endif
				}

				mediaflow_send_rtp(rcall->mf, rdata, rlen);
			}
		}
		deref_locked(rcall);
	}

 out:
	mem_deref(rid);
	mem_deref(rdata);
}

 static void process_rtx(struct call *call, struct rtp_header *rtp, struct mbuf *mb, size_t hdrpos)
 {
	 /* We need to re-construct the real RTP packet */
	 struct mbuf *real_mb;
	 struct rtp_header real_rtp;
	 size_t hdrlen;
	 uint16_t seq = ntohs(*(uint16_t *)((void*)&mb->buf[hdrpos]));
	 int err = 0;

	 info("process_rtx(%p): ssrc=%u seq=%u\n", call, rtp->ssrc, seq);

	 rtp->pt = PT_VP8;
	 rtp->ssrc = call->video.hi.ssrc;
	 rtp->seq = seq;
	 hdrlen = hdrpos - mb->pos;
	 
	 real_mb = mbuf_alloc(mbuf_get_left(mb));
	 err = rtp_hdr_encode(real_mb, rtp);
	 if (err) {
		 warning("process_rtx(%p): failed to encode RTP header: %m\n",
			 call, err);
		 goto out;
	 }
	 mbuf_write_mem(real_mb,
			&mb->buf[mb->pos + RTP_HEADER_SIZE],
			hdrlen - RTP_HEADER_SIZE);
	 mbuf_write_mem(real_mb,
			&mb->buf[hdrpos + sizeof(uint16_t)],
			mb->end - (hdrpos + sizeof(uint16_t)));
	 
	 real_mb->pos = 0;
	 err = rtp_hdr_decode(&real_rtp, real_mb);
	 if (err) {
		 warning("process_rtx(%p): could not decode real header: %m\n",
			 call, err);
		 goto out;
	 }
	 real_mb->pos = 0;

	 process_rtp(call, &real_rtp, real_mb, hdrlen);

 out:
	 mem_deref(real_mb);
 }

 
static void reflow_rtp_recv(struct mbuf *mb, void *arg)
{
	struct call *call = arg;
	struct rtp_header rtp;
	size_t pos;
	size_t hdrpos;
	bool has_frames = true;	
	int err = 0;

	if (!mb)
		return;

	pos = mb->pos;
	err = rtp_hdr_decode(&rtp, mb);
	if (err)
		return;

	hdrpos = mb->pos;
	mb->pos = pos;

	if (rtp.pt == PT_RTX)  {
		process_rtx(call, &rtp, mb, hdrpos);
		return;
	}
	else { 
		process_rtp(call, &rtp, mb, hdrpos);
		return;
	}

#if USE_RTX
	jb_put(call->video.jb, &rtp, mb);
	while(has_frames) {
		struct mbuf *new_mb;

		err = jb_get(call->video.jb, &rtp,
			     jbuf_lost_handler,
			     (void **)&new_mb, call);
		has_frames = err == 0;
		if (!err)  {
			process_rtp(call, &rtp, new_mb, hdrpos);
			mem_deref(new_mb);
		}
	}
#else
	(void)has_frames;
#endif
}

#if USE_RTX
static void rtx_send_handler(struct call *call,
			     struct gnack_rtx_stream *rs,
			     struct list *rtxl)
{
	struct le *le;

	LIST_FOREACH(rtxl, le) {
		struct gnack_rtx *rtx = le->data;
		struct mbuf mb;
		struct rtp_header rtp;

		mb.buf = rtx->plb;
		mb.pos = 0;
		mb.end = mb.size = rtx->pllen;
		rtp_hdr_decode(&rtp, &mb);

#if 0
		info("rtx_send: pt=%d seq=%d ssrc=%u ts=%u len=%u OSN[%d]=%d\n",
		     rtp.pt, rtp.seq, rtp.ssrc, rtp.ts, rtx->pllen,
		     rtx->plpos, ntohs(*(uint16_t *)((void*)&rtx->plb[rtx->plpos])));
#endif

		mediaflow_send_rtp(call->mf, rtx->plb, rtx->pllen);
	}
}
#endif


static void reflow_rtcp_recv(struct mbuf *mb, void *arg)
{
	struct call *call = arg;
	struct rtcp_msg *rtcp;
	int err;

	err = rtcp_decode(&rtcp, mb);
	if (err) {
		SFTLOG(LOG_LEVEL_WARN, "cannot decode RTCP packet\n", call);
		goto out;
	}

#if DEBUG_PACKET
	SFTLOG(LOG_LEVEL_INFO, "RTCP %H\n", call, rtcp_msg_print, rtcp);
#endif

	switch (rtcp->hdr.pt) {
	case RTCP_RTPFB:
		switch (rtcp->hdr.count) {				
#if USE_RTX
		case RTCP_RTPFB_GNACK: {
			struct rtp_stream *rs;
			uint32_t ssrc = rtcp->r.fb.ssrc_media;

			rs = video_rtx_find(call, ssrc);
			if (rs) {
				gnack_handler(call, &rs->rtx, rtx_send_handler, rtcp);
			}
			else {
				warning("rtcp(%p): gnack on unknown stream: ssrc=%u\n", call, ssrc);
			}
		}
			break;
#endif
		default:
			break;
		}
		break;

	case RTCP_SR: {
		uint32_t srsrc = rtcp->r.sr.ssrc;
		uint32_t last_ntp;
#if 0
		struct rtcp_rr *sr;

		sr = rtcp->r.sr.rrv;
		info("call(%p): RTCP-SR on ssrc: %u/%u ntp=%08x:%08x\n",
		     call, rtcp->r.sr.ssrc, sr->ssrc, rtcp->r.sr.ntp_sec, rtcp->r.sr.ntp_frac);
#endif
		last_ntp = ((rtcp->r.sr.ntp_sec & 0xffff) << 16)
			| ((rtcp->r.sr.ntp_frac & 0xffff0000) >> 16);
		
		send_rtcp_rr(call, srsrc, last_ntp);
	}
		break;
	}

	mem_deref(rtcp);

 out:
	return;

}


static void sft_http_resp_handler(int err, const struct http_msg *msg,
				  void *arg)
{
	struct sft_req_ctx *ctx = arg;
	const uint8_t *buf = NULL;
	size_t sz = 0;

	info("sft_resp: done err %d, %d bytes to send\n",
	     err, ctx->mb_body ? (int)ctx->mb_body->end : 0);
	if (err == ECONNABORTED)
		goto error;

	if (ctx->mb_body) {
		mbuf_write_u8(ctx->mb_body, 0);
		ctx->mb_body->pos = 0;

		buf = mbuf_buf(ctx->mb_body);
		sz = mbuf_get_left(ctx->mb_body);
	}

	if (buf) {
		info("sft_resp: msg %s\n", buf);
		if (buf[0] == '<') {
			uint8_t *c = (uint8_t*)strstr((char*)buf, "<title>");
			int errcode = 0;

			if (c) {
				c += 7;
				while ((size_t)(c - buf ) < sz && *c >= '0' && *c <= '9') {
					errcode *= 10;
					errcode += *c - '0';
					c++;
				}

				warning("sft_resp_handler: HTML error code %d\n", errcode);
				err = EPROTO;
				goto error;
			}
		}
	}
#if 0
	err = econn_message_decode(&cmsg, 0, 0, buf, sz);
	if (err) {
		warning("sft_http_resp_handler: failed to parse message: %m\n",
			err);
		goto error;
	}

	ecall_msg_recv((struct ecall *)call->provisional.icall,
		       0, 0,
		       cmsg->src_userid,
		       cmsg->src_clientid,
		       cmsg);
#endif
	
 error:
	if (!err)
		ctx->call->isprov = false;
	
	mem_deref(ctx);
}


static int sft_http_data_handler(const uint8_t *buf, size_t size,
				 const struct http_msg *msg, void *arg)
{
	struct sft_req_ctx *ctx = arg;
	bool chunked;
	int err = 0;

	chunked = http_msg_hdr_has_value(msg, HTTP_HDR_TRANSFER_ENCODING,
					 "chunked");
	(void)chunked;
	if (!ctx->mb_body) {
		ctx->mb_body = mbuf_alloc(1024);
		if (!ctx->mb_body) {
			err = ENOMEM;
			goto out;
		}
	}

	/* append data to the body-buffer */
	err = mbuf_write_mem(ctx->mb_body, buf, size);
	if (err)
		return err;


 out:
	return err;
}

static void ctx_destructor(void *arg)
{
	struct sft_req_ctx *ctx = arg;

	mem_deref(ctx->call);
	mem_deref(ctx->mb_body);
	mem_deref(ctx->http_req);
}


static int send_provisional_http(struct call *call,
				 const uint8_t *data, size_t len)
{
	struct sft_req_ctx *ctx;
	const char *base_url;
	char url[256];
	char origin[256];
	int err;

	if (!call->http_cli) {
		err = http_client_alloc(&call->http_cli, avs_service_dnsc());
		if (err) {
			warning("send_provisional: HTTP client failed: %m.\n",
				err);
			goto out;
		}
	}

	ctx = mem_zalloc(sizeof(*ctx), ctx_destructor);
	if (!ctx) {
		err = ENOMEM;
		goto out;
	}

	ctx->call = mem_ref(call);
	base_url = call->origin_url ? call->origin_url
		                    : avs_service_federation_url();
	snprintf(url, sizeof(url), "%s/sft/%s", base_url, call->callid);

	info("send_provisional_http: sending HTTP request to "
	     "%s on client: %p\n", url, call->http_cli);

	re_snprintf(origin, sizeof(origin),
		    "http://%J",
		    avs_service_sft_req_addr());
	err = http_request(&ctx->http_req,
			   call->http_cli,
			   "POST",
			   url,
			   sft_http_resp_handler,
			   sft_http_data_handler,
			   ctx, 
			   "Accept: application/json\r\n"
			   "Origin: %s\r\n"
			   "Content-Type: application/json\r\n"
			   "Content-Length: %zu\r\n"
			   "User-Agent: sft\r\n"
			   "\r\n"
			   "%b",
			   origin,
			   len, data, len);
	if (err) {
		warning("send_provisional_http: failed to send request: %m\n",
			err);
	}

 out:
	return err;
}

static int send_provisional(struct call *call,
			    struct econn_message *msg)
{
	char *data;
	int err;

	info("send_provisional(%p): prov=%d sessid=%s sft_url=%s sft_tuple=%j(cid=%u) msg=%H\n",
	     call, call->isprov, call->sessid, call->sft_url, &call->sft_tuple, call->sft_cid,
	     econn_message_brief, msg);

	if (call->sessid) {
		str_ncpy(msg->sessid_sender, call->sessid,
			 ARRAY_SIZE(msg->sessid_sender));
	}
		
	err = econn_message_encode(&data, msg);
	if (err)
		return err;

	if (call->isprov) {
		if (sa_isset(&call->sft_tuple, SA_ADDR)) {
			tc_send(call->federate.tc,
				&call->sft_tuple, call->sft_cid,
				(uint8_t *)data, str_len(data));
		}
		else {
			send_provisional_http(call,
					      (const uint8_t *)data,
					      str_len(data));
		}
	}
	else {
		assign_task(call, send_dce_msg, data, true);
	}
	
	mem_deref(data);

	return err;
}

static void pm_destructor(void *arg)
{
	struct pending_msg *pm = arg;

	list_unlink(&pm->le);
	mem_deref(pm->msg);
	mem_deref(pm->call);
}

static char *sft_tuple(struct call *call, struct group *group)
{
	const size_t slen = 512;
	char *tuple;
	uint16_t cid;

	cid = turnconn_lcid(group->federate.tc);

	if (!cid)
		str_dup(&tuple, group->federate.relay_str);
	else {		
		tuple = mem_zalloc(slen, NULL);
		info("sft_tuple: tuple=%p cid=%u\n", tuple, cid);
		if (!tuple)
			return NULL;

		re_snprintf(tuple, slen, "%s/%u",
			    group->federate.relay_str,
			    cid);
	}

	return tuple;
}


static int icall_send_handler(struct icall *icall,
			      const char *userid_sender,
			      struct econn_message *msg,
			      struct list *targets,
			      bool my_clients_only,
			      void *arg)
{
	struct call *call = arg;
	struct group *group;
	const char *convid;
	int err = 0;

	(void)targets;
	(void)my_clients_only;

	group = call ? call->group : NULL;

	SFTLOG(LOG_LEVEL_INFO,
	       "icall: %p/%p(issft:%d/isprov:%d) userid: %s "
	       "sft_tuple: %J(cid=%u) msg: %H\n",
	       call,
	       icall, call->icall, call->issft, call->isprov,
	       userid_sender,
	       &call->sft_tuple,
	       call->sft_cid,
	       econn_message_brief, msg);

	/* Override the sessid with the convid associated
	 * with this client's group
	 */
	convid = call->group ? call->group->id : NULL;
	if (convid) {
		str_ncpy(msg->sessid_sender, convid,
			 ARRAY_SIZE(msg->sessid_sender));
	}
	if (msg->msg_type == ECONN_SETUP) {
		if (call->sft->url) {
			msg->u.setup.url = mem_deref(msg->u.setup.url);
			str_dup(&msg->u.setup.url, call->sft->url);
		}
		if (group && group->federate.tc && group->federate.isready) {
			msg->u.setup.sft_tuple =
				mem_deref(msg->u.setup.sft_tuple);

			msg->u.setup.sft_tuple = sft_tuple(call, group);

			info("call(%p): setting tuple: %s\n", call, msg->u.setup.sft_tuple);
		}
		
		/* In the case the call is in update state
		 * we will need to convert a SETUP to an UPDATE
		 */
		if (call->update) {
			msg->msg_type = ECONN_UPDATE;
		}
	}

	if (err) {
		if (call->hconn) {
			http_ereply(call->hconn, 500, "Internal error");
			call->hconn = mem_deref(call->hconn);
		}
	}
	else {
		if (group && group->federate.tc && !group->federate.isready) {
			struct pending_msg *pm;

			pm = mem_zalloc(sizeof(*pm), pm_destructor);
			if (pm) {
				pm->call = mem_ref(call);
				econn_message_encode(&pm->msg, msg);

				list_append(&group->federate.pendingl,
					    &pm->le, pm);
			}
		}
		else {
			err = send_sft_msg(call, msg, 0);
		}
	}

	return err;
}


static void icall_start_handler(struct icall *icall,
				uint32_t msg_time,
				const char *userid_sender,
				const char *clientid_sender,
				bool video,
				bool should_ring,
				enum icall_conv_type conv_type,
				void *arg)
{
	struct call *call = arg;
	enum icall_call_type call_type;
	struct ecall *ecall = (struct ecall *)call->icall;

	SFTLOG(LOG_LEVEL_INFO, "\n", call);

	call_type = video ? ICALL_CALL_TYPE_VIDEO : ICALL_CALL_TYPE_NORMAL;
	if (call->issft) {
		ecall_set_sessid(ecall, call->sessid);
		ecall_set_propsync_handler(ecall, ecall_propsync_handler);	
		ICALL_CALLE(call->icall, answer, call_type, true);
	}
}

/* The client has answered: from here until the data channel is up
 * nothing else guards the call (the ecall connection timer stops once
 * DTLS is up, tmr_conn only starts with the data channel). Without a
 * deadline, a client that goes away after DTLS but before SCTP leaves
 * the call alive until usrsctp gives up on the association (~5 min).
 *
 * SFT calls are left alone: a federated SFT link does not necessarily
 * get a data channel of its own.
 */
static void call_setup_wait_dc(struct call *call)
{
	if (call->issft || call->dc_estab) {
		tmr_cancel(&call->tmr_setup);
		return;
	}

	tmr_start(&call->tmr_setup, TIMEOUT_DC_SETUP,
		  setup_timeout_handler, call);
}

static void icall_answer_handler(struct icall *icall, void *arg)
{
	struct call *call = arg;
	
	SFTLOG(LOG_LEVEL_INFO, "\n", call);
	call_setup_wait_dc(call);
}

#if 0
static void icall_media_estab_handler(struct icall *icall,
				   const char *userid,
				   const char *clientid,
				   bool update,
				   void *arg)
{
	struct call *call = arg;

	SFTLOG(LOG_LEVEL_INFO, "\n", call);
}
#endif

static void icall_audio_estab_handler(struct icall *icall,
				      const char *userid,
				      const char *clientid,
				      bool update,
				      void *arg)
{
	struct call *call = arg;
	
	SFTLOG(LOG_LEVEL_INFO, "\n", call);
}


static int send_sft_msg(struct call *call, struct econn_message *msg,
			int status)
{
	char *data = NULL;
	int err = 0;

	if (0 == status && call->issft && call->isprov) {
		send_provisional(call, msg);
	}
	else if (call->hconn) {
		if (status) {
			http_ereply(call->hconn, status, "Internal error");
		}
		else {
			err = econn_message_encode(&data, msg);
			if (err)
				goto out;

			info("send_sft_msg(%p): on hconn: %p\n",
			     call, call->hconn);
			http_creply(call->hconn, 200, "OK", "application/json",
				    "%s", data);
			mem_deref(data);
		}

		call->hconn = mem_deref(call->hconn);
	}

 out:
	return err;
}
	

static int send_dce_msg(struct call *call, void *arg)
{
	struct econn_message *msg = arg;
	int err;

	SFTLOG(LOG_LEVEL_INFO, "%H\n", call, econn_message_brief, msg);

	if (call->dc_estab)
		err = ecall_dce_sendmsg((struct ecall *)call->icall, msg);
	else {
		warning("send_dce_msg(%p): no datachannel\n", call);
		err = 0;
	}

	return err;
}

static int send_conf_conn(struct call *call, bool resp,
			  const char *sessid,
			  const char *srcid,
			  const char *dstid)
{
	struct group *group = call->group;
	struct econn_message *msg;
	int err = 0;

	if (!group)
		return EINVAL;

	if (!call->dc_estab && !call->sft_cid)
		return 0;
	
	msg = econn_message_alloc();
	if (!msg) {
		err = ENOMEM;
		goto out;
	}

	econn_message_init(msg, ECONN_CONF_CONN, sessid ? sessid : group->id);

	msg->resp = resp;
	if (0 == call->sft_cid) {
		assign_task(call, send_dce_msg, msg, false);
	}
	else {
		char *rstr = NULL;

		if (srcid)
			str_ncpy(msg->src_userid, srcid, sizeof(msg->src_userid));
		if (dstid)
			str_ncpy(msg->dest_userid, dstid, sizeof(msg->dest_userid));

		err = econn_message_encode(&rstr, msg);
		if (!err) {
			tc_send(group->federate.tc,
				&call->sft_tuple, call->sft_cid,
				(uint8_t *)rstr, str_len(rstr));
		}

		mem_deref(rstr);
	}

 out:
	mem_deref(msg);

	return 0;
}

static bool part_sort_handler(struct le *le1, struct le *le2, void *arg)
{
	struct econn_group_part *p1 = le1->data;
	struct econn_group_part *p2 = le2->data;

	(void)arg;

	return p1->ts <= p2->ts;
}


static int send_conf_part(struct call *call, uint64_t ts,
			  uint8_t *entropy, size_t entropylen,
			  bool include_self, bool resp)
{
	struct group *group = call->group;
	struct econn_message *msg;
	struct le *le;
	size_t n;
	int err = 0;

	if (!group)
		return EINVAL;

	if (!call->dc_estab && !call->sft_cid)
		return 0;
	
	msg = econn_message_alloc();
	if (!msg)
		return ENOMEM;

	econn_message_init(msg, ECONN_CONF_PART, "");

	msg->resp = resp;
	msg->u.confpart.timestamp = ts;
	msg->u.confpart.seqno = g_sft->seqno++;
	//msg->u.confpart.seqno = group->seqno;

	/* Generate entropy */
	if (entropy && entropylen) {
		msg->u.confpart.entropy = mem_ref(entropy);
		msg->u.confpart.entropylen = (uint32_t)entropylen;
	}
	
	n = list_count(&group->calll);

	if (n == 1) {
		if (group->started) {
			msg->u.confpart.should_start = false;
		}
		else {
			if (call->sft_url) {
				msg->u.confpart.should_start = false;
			}
			else {
				msg->u.confpart.should_start = true;
			}
			group->started = true;
		}
	}
	stringlist_append(&msg->u.confpart.sftl, g_sft->url);

	info("send_conf_part: group(%p)->calll has: %u elements ishost: %d\n",
	     group, (uint32_t)list_count(&group->calll), group->sft.ishost);
	
	LIST_FOREACH(&group->calll, le) {
		struct call *pcall = le->data;
		struct econn_group_part *part;

		if (!pcall || (!pcall->mf && !pcall->sft_cid))
			continue;

		if (!pcall->dc_estab && !pcall->sft_cid)
			continue;

		info("send_conf_part: group(%p)->pcall(%p) issft:%d\n", group, pcall, pcall->issft);
		/* only host SFTs collate participants */
		if (pcall->issft && !group->sft.ishost)
			continue;

		if (pcall->issft) {
			struct le *rle;

			info("send_confpart: call=%p pcall=%d include_self=%d\n", call, pcall, include_self);

			if (pcall->federate.url) {
				stringlist_append(&msg->u.confpart.sftl,
						  pcall->federate.url);
			}
			if (!include_self && pcall == call)
				continue;

			info("send_confpart: pcall(%p)->partl=%u\n", pcall, (uint32_t)list_count(&pcall->partl));
			LIST_FOREACH(&pcall->partl, rle) {
				struct participant *rpart = rle->data;

				/* The client populated participants, do NOT
				 * have a call associated with them, 
				 * we only want to add those, and not ourself
				 */
				if (rpart->call)
					continue;

				info("send_confpart: adding SFT(%p) ix=%lu "
				     "rpart:%p/%p %s/%s\n",
				     pcall, rpart->ix, rpart, rpart->call,
				     rpart->userid, rpart->clientid);
				
				part = econn_part_alloc(rpart->userid,
							rpart->clientid);
				if (!part) {
					err = ENOMEM;
					goto out;
				}
				part->ssrca = rpart->ssrca;
				part->ssrcv = rpart->ssrcv;

				part->authorized = false;
				part->muted_state = MUTED_STATE_UNMUTED;
				part->ts = rpart->ix;// - group->start_ts;

				list_append(&msg->u.confpart.partl,
					    &part->le, part);
			}
			continue;
		}

#if 0
		info("send_confpart: adding CLIENT call:%p part_ix=%lu %s/%s video_ssrc=%u\n",
		     pcall, pcall->part_ix, pcall->userid, pcall->clientid, pcall->video.ssrc);
#endif
		part = econn_part_alloc(pcall->userid, pcall->clientid);
		if (!part) {
			err = ENOMEM;
			goto out;
		}
		if (pcall->mf) {
			part->ssrca = mediaflow_get_ssrc(pcall->mf,
							 "audio", false);
			if (pcall->issft || (pcall->ver.major > 0 && pcall->ver.major < 10)) {
				part->ssrcv = mediaflow_get_ssrc(pcall->mf, "video", false);
			}
			else {
				part->ssrcv = pcall->video.ssrc;
			}
		}
		part->authorized = false;
		part->muted_state =
			pcall->muted ? MUTED_STATE_MUTED : MUTED_STATE_UNMUTED;
		part->ts = pcall->part_ix; //pcall->join_ts - group->start_ts;

		list_append(&msg->u.confpart.partl, &part->le, part);
	}

	n = list_count(&msg->u.confpart.partl);
	SFTLOG(LOG_LEVEL_INFO,
	       "icall: %p %s.%s: with %d parts should_start=%d\n",
	       call, call->icall,
	       call->userid, call->clientid,
	       n,
	       msg->u.confpart.should_start);

	if (group->sft.ishost)
		list_sort(&msg->u.confpart.partl, part_sort_handler, NULL);

	if (n > 0) {
		if (call->dc_estab)
			assign_task(call, send_dce_msg, msg, false);
		else if (call->sft_cid) {
			char *mstr = NULL;

			str_ncpy(msg->sessid_sender, call->group->id,
				 ARRAY_SIZE(msg->sessid_sender));
			str_ncpy(msg->src_userid, call->callid,
				 ARRAY_SIZE(msg->src_userid));
			str_ncpy(msg->dest_userid, call->federate.dstid,
				 ARRAY_SIZE(msg->dest_userid));
			
			err = econn_message_encode(&mstr, msg);
			if (err) {
				warning("send_conf_part: failed to "
					"encode message: %m\n", err);
			}
			else {
				tc_send(call->federate.tc,
					&call->sft_tuple, call->sft_cid,
					(uint8_t *)mstr, str_len(mstr));
				mem_deref(mstr);
			}
		}

		/* CONF_PART-Req to the host: send our streams along,
		 * the host answers with its own snapshot
		 */
		if (call->issft && !resp)
			sft_streams_start(call);
	}

 out:
	mem_deref(msg);

	return err;
}

static void group_send_conf_part_as_is(struct group *group,
				       const struct econn_message *cmsg)
{
	struct le *le;
	struct econn_message *msg = (struct econn_message *)cmsg;

	msg->resp = false;
	LIST_FOREACH(&group->calll, le) {
		struct call *call = le->data;
		
		if (call && call->active && call->dc_estab && !call->issft) {
			assign_task(call, send_dce_msg, (void *)msg, false);
		}
	}
}

static uint8_t *generate_entropy(size_t *lenp)
{
	uint8_t *entropy;
	size_t len;

	len = ENTROPY_LENGTH;
	entropy = mem_alloc(len, NULL);
	if (!entropy)
		return NULL;
	else {
		randombytes_buf(entropy, len);
		*lenp = len;
		return entropy;
	}
}

static void group_send_conf_part(struct group *group,
				 uint8_t *entropy, size_t entropylen)
{
	uint64_t now;
	struct le *le;
	bool sent = false;

	if (!group)
		return;
	
	now = tmr_jiffies();


	LIST_FOREACH(&group->calll, le) {
		struct call *call = le->data;

		/* CONFPART should only be sent to calls that are not
		 * federated, federated calls need a collated list
		 * from the host SFT
		 */
		if (call && call->active && !call->issft
		    && !call->sft_url
		    && !sa_isset(&call->sft_tuple, SA_ADDR)) {
			sent = true;
			send_conf_part(call, now, entropy, entropylen,
				       true, false);
		}
	}
	if (sent)
		group->seqno++;
}

struct fir_req {
	struct mbuf *mb;
	uint32_t ssrc;
	uint8_t *seq;
};

static int fir_encode_handler(struct mbuf *mb, void *arg)
{
	struct fir_req *fr = arg;

	/* FIR-FCI */
	/* 0                   1                   2                   3
	 * 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
	 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	 * |                              SSRC                             |
	 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	 * | Seq nr.       |    Reserved                                   |
	 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	 */

	mbuf_write_u32(mb, htonl(fr->ssrc)); /* SSRC of sender */
	mbuf_write_u8(mb, *fr->seq); /* seqno */
	*fr->seq = *fr->seq + 1;
	mbuf_write_u8(mb, 0);
	mbuf_write_u16(mb, 0);

	return 0;
}

static void send_fir(struct call *call)
{
	struct mbuf *mb = NULL;
	uint32_t lssrc;
	int err;

	if (call->video.hi.ssrc == 0 && call->video.lo.ssrc == 0)
		return;

	if (!call->mf)
		return;
	
	mb = mbuf_alloc(256);
	if (!mb) {
		SFTLOG(LOG_LEVEL_WARN, "RTCP buf failed\n", call);
		goto out;
	}

	lssrc = mediaflow_get_ssrc(call->mf, "video", true);
	if (call->video.hi.ssrc) {
		struct fir_req fr = {mb, call->video.hi.ssrc, &call->video.hi.fir_seq};
#if 0
		info("FIR: lssrc=%u rssrc=%u\n", lssrc, call->video.ssrc);
#endif
		mb->pos = 0;
		err = rtcp_encode(mb, RTCP_PSFB, RTCP_PSFB_FIR,
				  lssrc,
				  call->video.hi.ssrc,
				  fir_encode_handler, &fr);
		if (err) {
			SFTLOG(LOG_LEVEL_WARN, "RTCP encode failed: %m\n", call, err);
			goto out;
		}
		mediaflow_send_rtcp(call->mf, mb->buf, mb->end);
	}

	if (call->video.lo.ssrc) {
		struct fir_req fr = {mb, call->video.lo.ssrc, &call->video.lo.fir_seq};
		mb->pos = 0;
		err = rtcp_encode(mb, RTCP_PSFB, RTCP_PSFB_FIR,
				  lssrc,
				  call->video.lo.ssrc,
				  fir_encode_handler, &fr);
		if (err) {
			SFTLOG(LOG_LEVEL_WARN, "RTCP encode failed: %m\n", call, err);
			goto out;
		}
		
		mediaflow_send_rtcp(call->mf, mb->buf, mb->end);
	}

 out:
	mem_deref(mb);
	return;
}


static void fir_handler(void *arg)
{
	struct call *call = arg;

	send_fir(call);

	tmr_start(&call->tmr_fir, avs_service_fir_timeout(),
		  fir_handler, call);
}

static void conn_handler(void *arg)
{
	struct call *call = arg;

	info("conn_handler\n");
	
	if (call->alive) {
		call->alive = false;
		tmr_start(&call->tmr_conn, TIMEOUT_CONN, conn_handler, call);
	}
	else {	
		SFTLOG(LOG_LEVEL_INFO, "connection timeout\n", call);

		if (call->icall) {
			ICALL_CALL(call->icall, end);
		}
		else {
			/* SFT call federated over TURN: no icall to end,
			 * close it like a HANGUP from the peer.
			 */
			lock_write_get(g_sft->lock);
			call_close_handler(call, false);
			lock_rel(g_sft->lock);
		}
	}
}

/* SFT <-> SFT liveness.
 *
 * Client calls are kept alive by the client's PINGs (tmr_conn), but
 * nothing sends PINGs on a call between two SFTs. A peer SFT that went
 * away without a HANGUP (crash, SIGKILL, network) left its call, its
 * participants and so the group behind until restart; a draining SFT
 * never exited.
 *
 * Both SFTs now send a PING-Req every TIMEOUT_SFT_PING and answer
 * PING-Reqs. Any PING from the peer (re)arms tmr_conn, so the call
 * ends TIMEOUT_CONN after the peer was last heard of. tmr_conn is only
 * armed by the first PING from the peer: a peer SFT without PING
 * support (it ignores our PINGs) is not timed out.
 */
static int sft_send_ping(struct call *call, bool resp)
{
	struct econn_message msg;
	char *str = NULL;
	int err;

	/* SFT call with a data channel */
	if (call->icall)
		return ecall_ping((struct ecall *)call->icall, resp);

	/* SFT call federated over TURN */
	if (!call->group || !call->group->federate.tc || !call->sft_cid
	    || !call->federate.dstid)
		return ENOTCONN;

	econn_message_init(&msg, ECONN_PING, call->callid);
	msg.resp = resp;
	str_ncpy(msg.src_userid, call->callid, sizeof(msg.src_userid));
	str_ncpy(msg.dest_userid, call->federate.dstid,
		 sizeof(msg.dest_userid));

	err = econn_message_encode(&str, &msg);
	if (err)
		return err;

	tc_send(call->group->federate.tc,
		&call->sft_tuple, call->sft_cid,
		(uint8_t *)str, str_len(str));
	mem_deref(str);

	return 0;
}

static void sft_ping_handler(void *arg)
{
	struct call *call = arg;
	int err;

	err = sft_send_ping(call, false);
	if (err) {
		SFTLOG(LOG_LEVEL_WARN, "sending PING failed: %m\n",
		       call, err);
	}

	tmr_start(&call->tmr_ping, TIMEOUT_SFT_PING, sft_ping_handler, call);
}

static void sft_ping_start(struct call *call)
{
	if (!call->issft || tmr_isrunning(&call->tmr_ping))
		return;

	SFTLOG(LOG_LEVEL_INFO, "starting SFT PINGs\n", call);
	tmr_start(&call->tmr_ping, TIMEOUT_SFT_PING, sft_ping_handler, call);
}

static void sft_ping_recv(struct call *call, bool resp)
{
	tmr_start(&call->tmr_conn, TIMEOUT_CONN, conn_handler, call);

	if (!resp)
		sft_send_ping(call, true);
}

static int generate_provid(char **provid)
{
	crypto_hash_sha256_state ctx;
	const char hexstr[] = "0123456789abcdef";
	const size_t hlen = 16;
	unsigned char hash[crypto_hash_sha256_BYTES];
	const size_t blen = min(hlen, crypto_hash_sha256_BYTES);
	char *uuid = NULL;
	char *dest = NULL;
	size_t i;
	int err = 0;

	err = uuid_v4(&uuid);
	if (err) {
		warning("generate_provid: uuid failed\n");
		goto out;
	}
	
	err = crypto_hash_sha256_init(&ctx);
	if (err) {
		warning("generate_provid: hash init failed\n");
		goto out;
	}

	err = crypto_hash_sha256_update(&ctx,
					(const uint8_t*)uuid,
					strlen(uuid));
	if (err) {
		warning("generate_provid: hash update failed\n");
		goto out;
	}

	err = crypto_hash_sha256_final(&ctx, hash);
	if (err) {
		warning("generate_provid: hash final failed\n");
		goto out;
	}

	dest = mem_zalloc(blen * 2 + 1, NULL);
	if (!dest) {
		err = ENOMEM;
		goto out;
	}

	for (i = 0; i < hlen; i++) {
		dest[i * 2]     = hexstr[hash[i] >> 4];
		dest[i * 2 + 1] = hexstr[hash[i] & 0xf];
	}

	*provid = dest;

out:
	if (err) {
		mem_deref(dest);
	}
	mem_deref(uuid);
	return err;
}


static void start_provisional(struct group *group,
			      const char *url,
			      struct sa *tuple,
			      uint16_t cid,
			      uint8_t *entropy, size_t entropylen)
{
	struct call *call;
	char *provid = NULL;
	int err;

	/* If we already have a federation call for this group, use it */
	if (group->sft.call) {
		send_conf_part(group->sft.call, 0, entropy, entropylen,
			       false, false);
		return;
	}

	group->isfederated = true;

	err = generate_provid(&provid);
	if (err)
		goto out;

	err = alloc_call(&call, g_sft,
			 NULL,
			 NULL, 0,
			 NULL,
			 "sft", "_",
			 provid, provid,
			 false, false,
			 NUM_RTP_STREAMS, NUM_RTP_STREAMS,
			 true);

	if (err) {
		warning("start_provisional: could not allocate call: %m\n",
			err);
		goto out;
	}

	dict_add(g_sft->provisional.calls, provid, call);
	/* Call is now owned by dictionary */
	mem_deref(call);
	
	str_dup(&call->sft_url, url);
	sa_cpy(&call->sft_tuple, tuple);
	call->sft_cid = cid;
	call->issft = true;
	call->isprov = true;
	call->federate.tc = group->federate.tc;
	call->group = mem_ref(group);
	append_group(group, call);
	group->sft.call = mem_ref(call);
	if (0 == call->sft_cid)
		start_icall(call);
	else {
		struct econn_message msg;
		struct econn_props *props;
		char ltup[256];
		uint16_t lcid;

		lcid = turnconn_lcid(group->federate.tc);
		econn_message_init(&msg, ECONN_SETUP, provid);

		if (cid) {
			re_snprintf(ltup, sizeof(ltup), "%s/%u",
				    group->federate.relay_str, lcid);
		}
		else {
			re_snprintf(ltup, sizeof(ltup), "%s",
				    group->federate.relay_str);
		}
		msg.u.setup.sft_tuple = ltup;

		err = econn_props_alloc(&props, NULL);
		if (!err)
			err = econn_props_add(props, "sft_call", "true");
		if (err)
			goto out;
		msg.u.setup.props = props;
		
		send_provisional(call, &msg);

		mem_deref(props);
	}

 out:
	mem_deref(provid);
}


static void icall_datachan_estab_handler(struct icall *icall,
					 const char *userid,
					 const char *clientid,
					 bool update,
					 void *arg)
{
	struct call *call = arg;
	struct group *group;

	if (!call)
		return;

	group = call->group;

	if (call->issft && call->isprov) {
		SFTLOG(LOG_LEVEL_INFO,
		       "provisional call userid: %s clientid: %s update=%d\n",
		       call, userid, clientid, update);
	}
	/* When data channel establishes, don't use HTTP any more */
	call->isprov = false;
	call->dc_estab = true;
	tmr_cancel(&call->tmr_setup);
	
	SFTLOG(LOG_LEVEL_INFO,
	       "issft: %d group: %p userid: %s clientid: %s update=%d\n",
	       call, call->issft, group, userid, clientid, update);	

	/* Keep the video ssrcs learnt from the rid so far: video can
	 * flow before the data channel is up (e.g. if the data channel
	 * needed retransmissions), and clients only send the rid in the
	 * first packets of a stream, so a cleared ssrc would never be
	 * learnt again and the video not forwarded for the whole call.
	 * New ssrcs after a restart come with a rid, see process_rtp().
	 */
	if (call->mf) {
		call->audio.ssrc = mediaflow_get_ssrc(call->mf, "audio", false);
		SFTLOG(LOG_LEVEL_INFO, "call has version: %d.%d.%d\n",
		       call, call->ver.major, call->ver.minor, call->ver.build);
		if (call->issft || (call->ver.major > 0 && call->ver.major < 10)) {
			SFTLOG(LOG_LEVEL_INFO, "legacy ssrcv handling\n", call);
			call->video.ssrc = mediaflow_get_ssrc(call->mf, "video", false);
			call->video.hi.ssrc = call->video.ssrc;
			call->video.lo.ssrc = call->video.ssrc;
			call->video.hi.dd = mem_deref(call->video.hi.dd);
			call->video.lo.dd = mem_deref(call->video.lo.dd);
		}
	}

	memset(&call->video.hi.stats, 0, sizeof(call->video.hi.stats));
	memset(&call->video.lo.stats, 0, sizeof(call->video.lo.stats));
	call->audio.stats.freq_ms = 48;
	call->video.hi.stats.freq_ms = 90;
	call->video.lo.stats.freq_ms = 90;

	call->video.hi.fir_seq = 0;
	call->video.lo.fir_seq = 0;

	lock_write_get(call->twcc.lock);
	call->twcc.running = false;
	tmr_cancel(&call->twcc.tmr);	
	list_flush(&call->twcc.pktl);
	call->twcc.seqno = -1;
	call->twcc.resync_seq = -1;
	call->twcc.refts = 0;
	call->twcc.fbcnt = 0;
	lock_rel(call->twcc.lock);

	lock_write_get(g_sft->lock);
	/* If this is an SFT call, we need to move 
	 * the provisional call into a real call, 
	 * by sending a CONFCONN.
	 */
	if (call->issft) {
		ecall_set_confmsg_handler((struct ecall *)call->icall,
					  ecall_confmsg_handler);
		if (group) {
			send_conf_conn(call, false, NULL, call->callid, NULL);
		}
		sft_ping_start(call);
		sft_streams_start(call);
	}
	else {
		tmr_start(&call->tmr_fir, avs_service_fir_timeout(),
			  fir_handler, call);
		tmr_start(&call->tmr_conn, TIMEOUT_CONN, conn_handler, call);

		/* send initial CONPART only to non-federated calls */
		if (group && !call->sft_url
		    && !sa_isset(&call->sft_tuple, SA_ADDR)) {
			uint8_t *entropy;
			size_t entropylen;

			entropy = generate_entropy(&entropylen);
			if (entropy) {
				group_send_conf_part(group,
						     entropy, entropylen);
				sft_send_conf_part(group,
						   entropy, entropylen,
						   true, true);
				mem_deref(entropy);
			}
		}
	}
	lock_rel(g_sft->lock);

	/* If this is not an SFT call,
	 * but the call has an SFT URL or tuple, we should start
	 * a request for a provisional call on the host SFT
	 */
	if (!call->issft) {
		if ((call->sft_url
		     || sa_isset(&call->sft_tuple, SA_ADDR))
		    && !update) {
			uint8_t *entropy;
			size_t entropylen;

			entropy = generate_entropy(&entropylen);

			if (entropy) {
				start_provisional(group,
						  call->sft_url,
						  &call->sft_tuple,
						  call->sft_cid,
						  entropy, entropylen);
				mem_deref(entropy);
			}
		}
	}
}

static void icall_media_stopped_handler(struct icall *icall, void *arg)
{
	struct call *call = arg;
	
	SFTLOG(LOG_LEVEL_INFO, "\n", call);
}

#if 0
static void icall_leave_handler(int reason, uint32_t msg_time, void *arg)
{
	struct call *call = NULL;
	
	SFTLOG(LOG_LEVEL_INFO, "reason=%d\n", call, reason);
}
#endif

#if 0
static void icall_group_changed_handler(void *arg)
{
	struct call *call = arg;
	
	SFTLOG(LOG_LEVEL_INFO, "\n", call);
}
#endif

static bool group_exist_handler(char *key, void *val, void *arg)
{
	struct group *g = arg;

	return g == val;
}

static bool group_exists(struct sft *sft, struct group *group)
{
	struct group *g;

	if (!group)
		return false;
	
	g = dict_apply(sft->groups, group_exist_handler, group);

	return g != NULL;
}

static void close_sfts(struct group *group)
{
	bool has_calls = false;
	struct le *le;

	/* In case we are the host SFT
	 * we rely on other SFTs to take down their connections
	 */
	if (group->sft.ishost) {
		return;
	}
	
	/* First check if we have any non-SFT calls */
	le = group->calll.head;
	if (!le)
		return;
	
	while(le && !has_calls) {
		struct call *call = le->data;

		info("close_sfts(%p): %p(issft=%d/%d)\n",
		     group, call, call->issft, call->sft_url != NULL);
		has_calls = !call->issft;
		le = le->next;
	}

	if (has_calls) {
		info("close_sfts(%p): not closing, still has calls\n", group);
		return;
	}

	/* If we are here, it means all calls that are
	 * left in the group are SFTs, we need to close them
	 */
	le = group->calll.head;
	while(le) {
		struct call *call = le->data;

		le = le->next;

		info("close_sfts(%p): closing SFT call %p(%s)\n",
		     group, call, call->callid);

		if (call->icall) {
			ICALL_CALL(call->icall, end);
		}
		else if (call->sft_cid) {
			struct econn_message msg;
			char *rstr;
			int err;

			econn_message_init(&msg, ECONN_HANGUP, call->callid);
			str_ncpy(msg.dest_userid,
				 call->federate.dstid,
				 sizeof(msg.dest_userid));
			err = econn_message_encode(&rstr, &msg);
			if (!err) {
				tc_send(group->federate.tc,
					&call->sft_tuple, call->sft_cid,
					(uint8_t *)rstr, str_len(rstr));

				mem_deref(rstr);
			}
			call_close_handler(call, false);
		}
	}
}

static void close_call(struct call *call)
{
	struct le *le;

	call->mf = NULL;
	call->active = false;

	list_unlink(&call->group_le);	

	/* Remove all the participants this
	 * call is connected with
	 */
	LIST_FOREACH(&call->partl, le) {
		struct participant *part = le->data;
		struct call *other = NULL;

		if (part)
			other = part->call;
		else
			continue;

		if (call && other)
			assign_task(other, remove_participant, call, false);
	}
	list_flush(&call->partl);
	list_flush(&call->sft_partl);
}

static void sft_send_conf_part(struct group *group,
			       uint8_t *entropy, size_t entropylen,
			       bool ishost, bool resp)
{
	struct le *le;

	info("sft_send_conf_part: group(%p): ishost: %d resp: %d sft-call=%p\n",
	     group, ishost, resp, group->sft.call);

	if (!ishost && group->sft.call) {
		send_conf_part(group->sft.call, 0, entropy, entropylen,
			       false, resp);
		return;
	}

	LIST_FOREACH(&group->calll, le) {
		struct call *call = le->data;

		info("sft_send_conf_part: call:%p issft=%d isprov=%d\n",
		     call, call->issft, call->isprov);
		if (call->issft && !call->isprov) {
			send_conf_part(call, 0, entropy, entropylen,
				       true, resp);
		}
	}
}

static void call_close_handler(struct call *call, bool locked)
{
	char *callid = NULL;
	struct group *group = call->group;
	struct sft *sft = call->sft;
	struct le *le;
	bool issft;
	bool ishost = false;

	info("call_close_handler(%p): group=%p\n", call, group);
	tmr_cancel(&call->tmr_conn);
	tmr_cancel(&call->tmr_ping);
	tmr_cancel(&call->tmr_streams);

	issft = call->issft;
	if (group) {
		ishost = group->sft.ishost
		|| (!(call->sft_url || sa_isset(&call->sft_tuple, SA_ADDR)));
	}
	str_dup(&callid, call->callid);

	if (locked)
		lock_write_get(sft->lock);
	close_call(call);
	if (group && group->sft.call == call) {
		group->sft.call = mem_deref(call);
	}
	info("call_close_handler(%p): ishost=%d issft=%d refs=%u\n",
	     call, ishost, issft, mem_nrefs(call));
	dict_remove(sft->calls, callid);
	
	if (group_exists(sft, group)) {
		uint8_t *entropy;
		size_t entropylen;

		entropy = generate_entropy(&entropylen);
		if (entropy) {
			group_send_conf_part(group, entropy, entropylen);
			sft_send_conf_part(group,
					   entropy, entropylen,
					   ishost, ishost);
			mem_deref(entropy);
		}

		/* If call still has any pending requests for
		 * federation, make sure to remove them
		 */
		le = group->federate.pendingl.head;
		while(le) {
			struct pending_msg *pm = le->data;

			le = le->next;
			if (pm->call == call) {
				if (call->hconn) {
					warning("call_close_handler: no response from federation TURN server");
					http_ereply(call->hconn, 501, "No response from federation TURN server");
					call->hconn = mem_deref(call->hconn);
				}
				mem_deref(pm);
			}
		}
	}

	if (locked)
		lock_rel(sft->lock);

	mem_deref(callid);
}

static void icall_close_handler(struct icall *icall,
				int err,
				struct icall_metrics *metrics,
				uint32_t msg_time,
				const char *userid,
				const char *clientid,
				void *arg)
{
	struct call *call = arg;
	char *metrics_json = NULL;

	if (metrics)
		metrics_json = icall_metrics2json(metrics, NULL);

	SFTLOG(LOG_LEVEL_INFO,
	       "[%u] icall=%p callid=%s err=%d userid=%s clientid=%s "
	       "metrics: %s\n",
	       call, mem_nrefs(call), icall, call->callid, err,
	       userid, clientid, metrics_json);

	mem_deref(metrics_json);
	
	call_close_handler(call, true);
}


#if 0
static void icall_metrics_handler(const char *metrics_json, void *arg)
{
	struct call *call = arg;
	
	SFTLOG(LOG_LEVEL_INFO, "metrics: %s\n", call, metrics_json);
}
#endif

static void icall_vstate_handler(struct icall *icall,
				 const char *userid,
				 const char *clientid,
				 enum icall_vstate state,
				 void *arg)
{
	struct call *call = arg;
	
	SFTLOG(LOG_LEVEL_INFO,
	       "userid=%s clientid=%s state=%s\n",
	       call, userid, clientid,
	       icall_vstate_name(state));
}
	
static void icall_audiocbr_handler(struct icall *icall, const char *userid,
				   const char *clientid, int enabled,
				   void *arg)
{
	struct call *call = arg;
	
	SFTLOG(LOG_LEVEL_INFO,
	       "userid=%s clientid=%s enabled=%d\n",
	       call, userid, clientid, enabled);
}

static void icall_quality_handler(struct icall *icall,
				  const char *userid,
				  const char *clientid,
				  struct stats_report stats,
				  enum icall_conv_type peer,
				  void *arg)
{
	struct call *call = arg;

	SFTLOG(LOG_LEVEL_INFO,
	       "userid=%s clientid=%s rtt=%u uploss=%u downloss=%u\n",
	       call, userid, clientid,
	       stats.rtt.candidate_pair,
	       stats.loss_percentages.direction.tx,
	       stats.loss_percentages.direction.rx);
}

static int send_propsync(struct call *call, struct econn_props *props,
			 const char *userid, const char *clientid, bool resp)
{
	struct econn_message pmsg;
	char *pstr = NULL;
	size_t plen;
	int err;

	if (!call || !props)
		return EINVAL;

	if (call->mf) {
		if (!call->dc_estab)
			return ENOSYS;
	}

	econn_message_init(&pmsg, ECONN_PROPSYNC, NULL);

	pmsg.resp = resp;
	pmsg.age = 0;
	pmsg.u.propsync.props = props;
	str_ncpy(pmsg.src_userid, userid, sizeof(pmsg.src_userid));
	str_ncpy(pmsg.src_clientid, clientid, sizeof(pmsg.src_clientid));
	/* Add a destination id if we are sending a federation request */
	if (!call->mf && call->federate.dstid) {
		str_ncpy(pmsg.dest_userid, call->federate.dstid,
			 sizeof(pmsg.dest_userid));
	}

	err = econn_message_encode(&pstr, &pmsg);
	if (err) {
		SFTLOG(LOG_LEVEL_WARN, "failed to encode message\n", call);
		goto out;
	}

	plen = str_len(pstr);
	if (call->mf) {
		err = mediaflow_send_dc(call->mf, (uint8_t *)pstr, plen);
		if (err) {
			SFTLOG(LOG_LEVEL_WARN, "failed to send PROPSYNC message\n", call);
			goto out;
		}
		ecall_trace((struct ecall *)call->icall, &pmsg, true,
			    ECONN_TRANSP_DIRECT, "DataChan %H\n",
			    econn_message_brief, &pmsg);
	}
	else {
		if (call->group && call->group->federate.tc && call->sft_cid) {
			tc_send(call->group->federate.tc,
				&call->sft_tuple, call->sft_cid,
				(uint8_t *)pstr, plen);
		}
	}
 out:
	mem_deref(pstr);

	return err;
}

#if 0
static int group_send_propsync(struct group *group)
{
	struct le *le;
	
	LIST_FOREACH(&group->calll, le) {
		struct call *call = le->data;
		
		if (call->issft)
			continue;

		send_propsync(call, call->props,
			      call->userid, call->clientid, false);
	}

	return 0;
}
#endif

static int ecall_ping_handler(struct ecall *ecall,
			      bool response,
			      void *arg)
{
	struct call *call = arg;

#if 0
	SFTLOG(LOG_LEVEL_INFO, "\n", call);
#endif
	
	if (call->issft) {
		sft_ping_recv(call, response);
		return 0;
	}

	tmr_start(&call->tmr_conn, TIMEOUT_CONN, conn_handler, call);

	/* Only answer requests: answering responses too would make two
	 * SFTs that both send requests ping-pong forever.
	 */
	if (!response)
		ecall_ping(ecall, true);

	return 0;
}


static int ecall_propsync_handler(struct ecall *ecall,
				  struct econn_message *msg,
				  void *arg)
{
	struct call *call = arg;
	struct le *le;
	const char *muted_str;
	const char *ss_str;

	SFTLOG(LOG_LEVEL_INFO, "\n", call);

	mem_deref(call->props);
	call->props = mem_ref(msg->u.propsync.props);	

	muted_str = econn_props_get(call->props, "muted");
	if (muted_str)
		call->muted = streq(muted_str, "true");
	else
		call->muted = false;
	/* Mark screenshare */
	ss_str = econn_props_get(call->props, "screensend");
	if (ss_str) {
		bool screenshare = streq(ss_str, "true");
		if (screenshare != call->screenshare) {
			info("call(%p): screenshare: %s -> %s\n",
			     call,
			     call->screenshare ? "YES" : "NO",
			     screenshare ? "YES" : "NO");
		}
		call->screenshare = screenshare;
	}
	else {
		call->screenshare = false;
	}

	// Send same packet to all members of this group
	LIST_FOREACH(&call->partl, le) {
		struct participant *part = le->data;
		bool auth = false;
		bool issft = false;
		bool from_sft = call->issft;
			

		issft = part->call ? part->call->issft : false;
		auth = from_sft || (issft || part->auth);

		info("propsync: sending propsync to: part=%p/%p(issft=%d)/%d\n",
		     part, part->call, issft, auth);
		
		if (!part || !part->call)
			continue;

		if (auth) {
			ref_locked(part->call);
			send_propsync(part->call, call->props,
				      msg->src_userid,
				      msg->src_clientid, true);
			deref_locked(part->call);
		}
	}

	return 0;
}

/*
static int deref_tc_handler(void *arg)
{
	mem_deref(arg);

	return 0;
}
*/

static void group_destructor(void *arg)
{
	struct group *group = arg;
	//void *tc;

	info("group_destructor(%p): id=%s\n", group, group->id);

	//tc = group->federate.tc;
	//group->federate.tc = NULL;
	
	//worker_assign_main(deref_tc_handler, tc);
	mem_deref(group->federate.tc);
	mem_deref(group->id);
}

static void farg_destructor(void *arg)
{
	struct start_fed_arg *farg = arg;

	mem_deref(farg->group);
}

static int alloc_group(struct sft *sft,
		       struct group **groupp,
		       const char *groupid,
		       struct zapi_ice_server *turn)
{
	struct group *group;
	bool isfederated = turn != NULL;

	info("alloc_group: new group with id: %s federated=%d\n",
	     groupid, isfederated);
	
	group = mem_zalloc(sizeof(*group), group_destructor);
	if (!group)
		return ENOMEM;

	group->start_ts = tmr_jiffies();
	group->seqno = 1;
	str_dup(&group->id, groupid);
	list_init(&group->calll);

	lock_write_get(sft->lock);
	dict_add(sft->groups, groupid, group);
	lock_rel(sft->lock);
	//mem_deref(group); /* group is now owned by dictionary */
	sft->stats.group_cnt++;

	if (isfederated) {
		struct start_fed_arg *f;

		f = mem_zalloc(sizeof(*f), farg_destructor);
		f->group = mem_ref(group);
		f->turn = *turn;
		worker_assign_task(worker_get(group->id),
				   start_federation_task,
				   f);
	}

	if (groupp)
		*groupp = group;

	return 0;
}

static int remove_participant(struct call *call, void *arg)
{
	struct le *le;
	bool found = false;
	struct call *other = arg;

	info("remove_participant: %p(refs=%u)/%p(refs=%u)\n",
	     call, mem_nrefs(call),
	     other, mem_nrefs(other));
	
	if (call == other)
		return 0;

	lock_write_get(g_sft->lock);
	/* Free the stream used to forward the leaving call's audio */
	rtp_stream_reset(call, other->audio.ssrc, RTP_STREAM_TYPE_AUDIO);

	le = call->partl.head;
	while(le && !found) {
		struct participant *part = le->data;

		le = le->next;

		if (!part)
			continue;

		if (part->call == other) {
			if (call->mf) {
				mediapump_remove_ssrc(call->mf, part->ssrca);
				mediapump_remove_ssrc(call->mf, part->ssrcv);
			}
			info("remove_part: part=%p(refs=%d)\n",
			     part, (int)mem_nrefs(part));

			mem_deref(part);
			found = true;
		}
	}
	lock_rel(g_sft->lock);

	return 0;
}

static void terminate_handler(void *arg)
{
	(void)arg;

	avs_service_terminate();
}

static int service_terminate(void *arg)
{
	(void)arg;

	tmr_start(&g_sft->tmr_terminate, 0, terminate_handler, NULL);

	return 0;
}


static void call_destructor(void *arg)
{
	struct call *call = arg;
	struct group *group = call->group;
	struct sft *sft = call->sft;

	SFTLOG(LOG_LEVEL_INFO, "\n", call);
	
	tmr_cancel(&call->tmr_setup);
	tmr_cancel(&call->tmr_rr);
	tmr_cancel(&call->tmr_fir);
	tmr_cancel(&call->tmr_conn);
	tmr_cancel(&call->tmr_ping);
	tmr_cancel(&call->tmr_streams);
	tmr_cancel(&call->tmr_q);
	tmr_cancel(&call->video.tmr_ssrcv);
	lock_write_get(call->twcc.lock);
	call->twcc.running = false;
	tmr_cancel(&call->twcc.tmr);
	list_flush(&call->twcc.pktl);
	lock_rel(call->twcc.lock);
	mem_deref(call->twcc.lock);

	close_call(call);
	list_flush(&call->partl);
	list_flush(&call->pending_streaml);

	mem_deref(call->turnv);
	mem_deref(call->callid);
	mem_deref(call->clientid);
	mem_deref(call->userid);
	mem_deref(call->sessid);
	mem_deref(call->props);
	mem_deref(call->sft_url);
	mem_deref(call->origin_url);
	mem_deref(call->icall);
	mem_deref(call->http_cli);

	rtp_stream_destroy(call->audio.rtps.v, call->audio.rtps.c);
	rtp_stream_destroy(call->video.rtps.v, call->video.rtps.c);
	
	list_flush(&call->video.select.streaml);

	/* Finally check, if we were the last participant in the group,
	 * if we were, remove group.
	 */
	info("call(%p): belongs to group: %p(%s) in group: %d\n",
	     call, group,
	     group ? group->id : "?",
	     group ? (int)list_count(&group->calll) : (int)0);

	if (group)
		close_sfts(group);

	if (group && group->calll.head == NULL) {
		dict_remove(sft->groups, group->id);
		/* Not while the module closes: the service is already
		 * terminating and the workers are gone.
		 */
		if (avs_service_is_draining() && !sft->closing
		    && dict_count(sft->groups) == 0) {

			worker_assign_main(service_terminate, NULL);
		}
	}
	
	mem_deref(call->group);
	mem_deref(call->federate.url);
	mem_deref(call->federate.dstid);
#if USE_RTX
	mem_deref(call->video.jb);
#endif
	mem_deref(call->video.hi.dd);
	mem_deref(call->video.lo.dd);
	mem_deref(call->lock);
}

static struct participant *find_part_by_userclient(struct list *partl,
						   const char *userid,
						   const char *clientid,
						   uint32_t ssrca,
						   uint32_t ssrcv)
{
	struct participant *part;
	struct le *le;
	bool found = false;

	le = partl->head;
	while(le && !found) {
		part = le->data;
		le = le->next;
#if 0
		info("find_part_by_userclient: partl=%p userid:%s==%s clientid:%s==%s\n",
		     partl, userid, part->userid, clientid, part->clientid);
#endif
		if (part && part->userid && part->clientid) {
			found = streq(part->userid, userid)
				&& streq(part->clientid, clientid);
			if (found) {
				if (ssrca)
					found = found && ssrca == part->ssrca;
				if (ssrcv)
					found = found && ssrcv == part->ssrcv;
			}
		}
	}

	return found ? part : NULL;
}

static struct econn_group_part *find_in_confpart(const struct list *partl,
						 const char *userid,
						 const char *clientid,
						 uint32_t ssrca,
						 uint32_t ssrcv)
{
	struct econn_group_part *part = NULL;
	struct le *le;
	bool found = false;


	if (!userid || !clientid)
		return NULL;
	
	le = partl->head;
	while(le && !found) {
		part = le->data;
		le = le->next;

		found = streq(part->userid, userid)
			&& streq(part->clientid, clientid)
			&& ssrca == part->ssrca
			&& ssrcv == part->ssrcv;
	}

	return found ? part : NULL;
}


static void sft_confpart_handler(const struct econn_message *msg,
				 void *arg)
{
	struct call *call = arg;
	struct participant *rpart;
	struct group *group = call ? call->group : NULL;
	struct le *le;
	const struct list *partl = &msg->u.confpart.partl;
	struct list *call_partl;
	struct list tpl = LIST_INIT;
	bool resp = false;

	SFTLOG(LOG_LEVEL_INFO, "CONFPART-%s participants: %d\n",
	       call, msg->resp ? "Resp" : "Req", list_count(partl));	

	if (msg->resp) {
		resp = true;
		group_send_conf_part_as_is(call->group, msg);
	}

	call_partl = resp ? &call->sft_partl : &call->partl;

	if (resp) {
		tpl = *call_partl;
		list_init(call_partl);
#if 0
		/* First remove all previous participants */
		le = call_partl->head;
		while(le) {
			rpart = le->data;
			le = le->next;
			/* Our own group is regsitered with call,
			 * keep that in
			 */
			if (NULL == rpart->call)
				mem_deref(rpart);
		}
#endif
	}
	else { /* request */
		/* cleanup all removed participants */
		le = call_partl->head;
		while(le) {
			struct econn_group_part *part;
			
			rpart = le->data;
			le = le->next;

			if (rpart->call)
				continue;
			
			part = find_in_confpart(partl,
						rpart->userid,
						rpart->clientid,
						rpart->ssrca,
						rpart->ssrcv);
			if (!part)
				mem_deref(rpart);
		}
	}

	LIST_FOREACH(partl, le) {
		struct econn_group_part *part = le->data;
		struct participant *tpart;
		//struct auth_part *aup;

#if 1
		SFTLOG(LOG_LEVEL_INFO, "resp: %d part_ix: %lu part: %s.%s ssrca=%u ssrcv=%u auth=%d ts=%llu\n",
		       call, resp, call->part_ix, part->userid, part->clientid, part->ssrca, part->ssrcv, part->authorized, part->ts);
#endif
		rpart = find_part_by_userclient(call_partl,
						part->userid,
						part->clientid,
						part->ssrca,
						part->ssrcv);
		if (rpart)
			continue;

		if (tpl.head == NULL) {
			tpart = NULL;
		}
		else {
			tpart = find_part_by_userclient(&tpl,
							part->userid,
							part->clientid,
							0, 0);
			info("sft_confpart_handler: part=%s.%s tpart=%p\n",
			     part->userid, part->clientid, tpart);
		}

		rpart = mem_zalloc(sizeof(*rpart), part_destructor);
		if (!rpart) {
			warning("sft_confpart_handler: failed rpart\n");
			continue;
		}

		//lpart->group = group;
		//lpart->call = mem_ref(other);
		str_dup(&rpart->userid, part->userid);
		str_dup(&rpart->clientid, part->clientid);
		rpart->ssrca = part->ssrca;
		rpart->ssrcv = part->ssrcv;
		rpart->level = AUDIO_LEVEL_ABS_SILENCE;
		if (tpart) {
			rpart->simulcast = tpart->simulcast;
			rpart->level = tpart->level;
		}
		pending_stream_apply(call, rpart);
		//rpart->ts = call->join_ts + part->ts;
		rpart->ix = group ? group->part_ix++ : 0;

		list_init(&rpart->authl);
		list_append(call_partl, &rpart->le, rpart);
	}
	list_flush(&tpl);

	if (!resp && group) {
		uint8_t *entropy;
		size_t entropylen;

		entropy = generate_entropy(&entropylen);
		if (entropy) {
			group_send_conf_part(group, entropy, entropylen);
			sft_send_conf_part(group, entropy, entropylen,
					   group->sft.ishost, true);
			//send_conf_part(call, 0, NULL, 0, true, true);

			mem_deref(entropy);
		}
		sft_send_propsyncs(call);
		sft_send_conf_streams(call);
	}
}

static void aup_destructor(void *arg)
{
	struct auth_part *aup = arg;

	mem_deref(aup->userid);
}


static void ecall_confpart_handler(struct ecall *ecall,
				   const struct econn_message *msg,
				   void *arg)
{
	struct call *call = arg;
	struct participant *lpart;
	struct participant *rpart;
	struct le *le;

	const struct list *partl = &msg->u.confpart.partl;

	SFTLOG(LOG_LEVEL_INFO, "participants: %d\n",
	       call, list_count(partl));

	deauth_call(call, false);
	LIST_FOREACH(partl, le) {
		struct econn_group_part *part = le->data;
		struct auth_part *aup;

#if 1
		SFTLOG(LOG_LEVEL_INFO, "part: %s.%s ssrca=%u ssrcv=%u auth=%d\n",
		       call, part->userid, part->clientid, part->ssrca, part->ssrcv, part->authorized);
#endif

		/* Find the call for the participant */
		rpart = call2part(call, part->userid, part->clientid);
		if (!rpart || !rpart->call)
			continue;

		rpart->auth = part->authorized;

		/* lookup ourselves in the remote participant's list */
		lpart = call2part(rpart->call,
				  call->userid, call->clientid);
		if (!lpart)
			continue;

		aup = mem_zalloc(sizeof(*aup), aup_destructor);
		str_dup(&aup->userid, part->userid);
		aup->ssrca = part->ssrca;
		aup->ssrcv = part->ssrcv;
		aup->auth = part->authorized;

		list_append(&lpart->authl, &aup->le, aup);

		send_propsync(rpart->call, call->props,
			      call->userid, call->clientid, true);
	}
}

static void vs_destructor(void *arg)
{
	struct video_stream *vs = arg;

	mem_deref(vs->userid);
}

static void attach_video_stream(struct call *call, const char *userid, uint32_t quality, int ix)
{
	struct video_stream *vs;

	info("attach_video_stream(%p): userid=%s at index=%d q=%d\n",
	     call, userid, ix, quality);

	vs = mem_zalloc(sizeof(*vs), vs_destructor);
	if (!vs)
		goto out;

	str_dup(&vs->userid, userid);
	vs->ix = ix;
	vs->q = quality;
	info("attach_video_stream(%p): appending userid=%s(vs=%p) "
	     "at index=%d\n",
	     call, userid, vs, vs->ix);

	list_append(&call->video.select.streaml, &vs->le, vs);
 out:
	return;
}

#if TEST_QUALITY_SWITCH
static void timeout_q_switch(void *arg)
{
	struct call *call = arg;
	struct le *le;
	enum video_stream_q q;


	LIST_FOREACH(&call->video.select.streaml, le) {
		struct video_stream *vs = le->data;

		switch (vs->q) {
		case VIDEO_STREAM_Q_ANY:
			q = VIDEO_STREAM_Q_HI;
			break;
			
		case VIDEO_STREAM_Q_HI:
			q = VIDEO_STREAM_Q_LO;
			break;
			
		case VIDEO_STREAM_Q_LO:
			q = VIDEO_STREAM_Q_HI;
			break;
		}
		info("timeout_q_switch(%p): %d -> %d\n", call, vs->q, q);

		vs->q = q;
	}
	
	tmr_start(&call->tmr_q, 5000, timeout_q_switch, call);
}
#endif

static void select_video_streams(struct call *call,
				 const char *mode,
				 const struct list *streaml)
{		
	struct le *le;
	int ix = 0;
	
	if (streq(mode, "level")) {
		call->video.select.mode = SELECT_MODE_LEVEL;
		return;
	}
	
	info("select_video_streams(%p): list mode\n", call);
		
	if (!call->group)
		return;

	call->video.select.mode = SELECT_MODE_LIST;

	lock_write_get(call->lock);
	list_flush(&call->video.select.streaml);
	LIST_FOREACH(streaml, le) {
		struct econn_stream_info *si = le->data;

		attach_video_stream(call, si->userid, si->quality, ix);
		++ix;
	}
#if TEST_QUALITY_SWITCH
	tmr_start(&call->tmr_q, 5000, timeout_q_switch, call);
#endif

	/* If we have un-used RTP stream-slots, reset the ssrc */
	if (ix < call->video.rtps.c) {
		int i;
		for(i = ix; i < call->video.rtps.c; ++i) {
			struct rtp_stream *rs = &call->video.rtps.v[i];
			rs->current_ssrc = 0;
			rs->src_ssrcv = 0;
			rs->pending_ssrcv = 0;
		}
	}
	lock_rel(call->lock);
}


static void ecall_confstreams_handler(struct ecall *ecall,
				      const struct econn_message *msg,
				      void *arg)
{
	struct call *call = arg;
	struct le *le;
	bool ishost = call->group ? call->group->sft.ishost : false;

	/* SFT calls get a CONF_STREAMS every TIMEOUT_SFT_STREAMS,
	 * changes are logged below
	 */
	if (call->issft) {
		debug("ecall_confstreams_handler(%p): issft=%d(ishost=%d) "
		      "ecall=%p group=%p n=%d\n",
		      call, call->issft, ishost, ecall, call->group,
		      (int)list_count(&msg->u.confstreams.streaml));
	}
	else {
		info("ecall_confstreams_handler(%p): issft=%d(ishost=%d) "
		     "ecall=%p group=%p n=%d\n",
		     call, call->issft, ishost, ecall, call->group,
		     (int)list_count(&msg->u.confstreams.streaml));
	}

	if (call->issft) {
		struct list *partl = ishost ? &call->partl : &call->sft_partl;
		struct econn_message *rmsg = NULL;

		/* As host, relay the streams to the other SFTs, they
		 * have no other way of learning about them
		 */
		if (ishost && call->group) {
			rmsg = econn_message_alloc();
			if (rmsg) {
				econn_message_init(rmsg, ECONN_CONF_STREAMS,
						   call->group->id);
				rmsg->resp = true;
			}
		}

		LIST_FOREACH(&msg->u.confstreams.streaml, le) {
			struct econn_stream_info *si = le->data;
			struct participant *part;
			bool changed = false;

			if (!si->ssrcv.hi && !si->ssrcv.lo)
				continue;

			part = find_part_by_userclient(partl,
						       si->userid,
						       "_",
						       0,
						       0);
			if (part) {
				uint32_t ohi = part->simulcast.ssrcv_hi;
				uint32_t olo = part->simulcast.ssrcv_lo;

				if (si->ssrcv.hi && si->ssrcv.hi != ohi) {
					part->simulcast.ssrcv_hi = si->ssrcv.hi;
					changed = true;
				}
				if (si->ssrcv.lo && si->ssrcv.lo != olo) {
					part->simulcast.ssrcv_lo = si->ssrcv.lo;
					changed = true;
				}
				if (changed) {
					info("ecall_confstreams_handler(%p): "
					     "part=%p(%s.%s) simulcast: "
					     "hi:%u->%u lo:%u->%u\n",
					     call, part, si->userid,
					     si->ssrcv.clientid,
					     ohi, part->simulcast.ssrcv_hi,
					     olo, part->simulcast.ssrcv_lo);
				}
			}
			else {
				/* The CONF_PART introducing this participant
				 * has not arrived yet, keep the ssrcs until
				 * it does, otherwise its video is never
				 * forwarded.
				 */
				changed = pending_stream_set(call, si->userid,
							     si->ssrcv.clientid,
							     si->ssrcv.hi,
							     si->ssrcv.lo);
				if (changed) {
					info("ecall_confstreams_handler(%p): "
					     "participant not found: %s.%s "
					     "hi:%u lo:%u, keeping as "
					     "pending\n",
					     call, si->userid,
					     si->ssrcv.clientid,
					     si->ssrcv.hi, si->ssrcv.lo);
				}
			}

			/* Only relay what changed: the periodic snapshots
			 * the host sends to each SFT already carry
			 * everything, relaying every snapshot would multiply
			 * the traffic by the number of SFTs.
			 */
			if (rmsg && changed) {
				append_stream_info(rmsg, si->userid,
						   si->ssrcv.clientid,
						   si->ssrcv.hi, si->ssrcv.lo);
			}
		}

		if (rmsg && !list_isempty(&rmsg->u.confstreams.streaml))
			send_streams_to_sfts(call->group, call, rmsg);
		mem_deref(rmsg);

		return;
	}
	
	select_video_streams(call,
			     msg->u.confstreams.mode,
			     &msg->u.confstreams.streaml);
}


static void ecall_confmsg_handler(struct ecall *ecall,
				  const struct econn_message *msg,
				  void *arg)
{
	struct call *call = arg;
	struct group *group = NULL;
	const char *groupid;
	int err;
	
	switch (msg->msg_type) {
	case ECONN_CONF_PART:
		if (call->issft) {
			sft_confpart_handler(msg, arg);
		}
		else {
			ecall_confpart_handler(ecall, msg, arg);
		}
		break;

	case ECONN_CONF_STREAMS:
		ecall_confstreams_handler(ecall, msg, arg);
		break;

	case ECONN_CONF_CONN:
		/* CONF_CONN on data channel comes only 
		 * in SFT calls, we distinguish between
		 * requests and responses, requests are only
		 * received on the host SFT, while responses
		 * on individual SFTs
		 */
		group = call->group;
		info("ecall_confmsg_handler: CONF_CONN-%s on sessid=%s "
		     "issft=%d group=%p\n",
		     msg->resp ? "Resp" : "Req", msg->sessid_sender,
		     call->issft, group);
		if (!call->issft) {
			err = EPROTO;
			goto out;
		}
		if (msg->resp) {
			/* When we receive a CONFCONN-response,
			 * we must update the participant list
			 * on the connected SFT
			 */
			if (group) {
				uint8_t *entropy;
				size_t entropylen;

				entropy = generate_entropy(&entropylen);
				if (entropy) {
					send_conf_part(call,
						       0,
						       entropy, entropylen,
						       false, false);
					mem_deref(entropy);
				}
			}
			else {
				warning("ecall_confmsg_handler(%p): "
					"no group\n",
					call);
			}
		}
		else { /* CONFCONN-Req */
			if (!group) {
				groupid = msg->sessid_sender;
				group = find_group(g_sft, groupid);
			}				
			if (!group) {
				warning("ecall_confmsg_handler: no group: "
					"%s found\n",
					groupid);
			}
			else {
				lock_write_get(g_sft->lock);
				if (ecall) {
					char *callid;
				
					info("ecall_confmsg_handler(%p): appending SFT "
					     "call to group: %s(%p)\n",
					     call, groupid, group);
				
					callid = make_callid(groupid,
							     msg->src_userid,
							     call->callid);

					dict_add(g_sft->calls, callid, call);
					dict_remove(g_sft->provisional.calls,
						    call->callid);
					call->callid = mem_deref(call->callid);
					call->callid = callid;				
					if (!call->group) {
						call->group = group;
						append_group(group, call);
					}
				}

				/* Only host SFTs receive CONFCONN-Reqs */
				group->sft.ishost = !msg->resp;
				send_conf_conn(call, true, NULL, call->callid, call->federate.dstid);
				/* The call is in the group now */
				sft_streams_start(call);
				lock_rel(g_sft->lock);
			}
		}
		break;

	default:
		warning("ecall_confmsg_handler: unhandled message: %s\n",
			econn_msg_name(msg->msg_type));
		break;
	}

 out:
	(void)err;
	return;
}


static char *make_callid(const char *convid,
			 const char *userid,
			 const char *clientid)
{
	size_t n;
	char *callid;

	n = str_len(convid);
	n += str_len(userid);
	n += str_len(clientid);
	n += 5;

	callid = mem_zalloc(n, NULL);
	if (!callid)
		return NULL;

	re_snprintf(callid, n, "%s.%s.%s", convid, userid, clientid);

	return callid;
}


static int alloc_icall(struct call *call,
		       struct zapi_ice_server *turnv, size_t turnc,
		       const char *cid,
		       bool provisional)
{
	struct ecall *ecall;
	struct icall *icall;
	struct list *ecalls;
	int err = 0;
	size_t i;

	lock_write_get(call->sft->lock);
	ecalls = provisional ? &call->sft->provisional.ecalls
		             : &call->sft->ecalls,
	err = ecall_alloc(&ecall, ecalls,
			  ICALL_CONV_TYPE_ONEONONE,
			  ICALL_CALL_TYPE_NORMAL,
			  NULL, call->sft->msys,
			  cid, SFT_USERID, call->sft->uuid);
	lock_rel(call->sft->lock);
	if (err) {
		SFTLOG(LOG_LEVEL_WARN, "ecall_alloc failed: %m\n",
		       call, err);
		goto out;
	}
	if (!provisional) {
		ecall_set_confmsg_handler(ecall, ecall_confmsg_handler);
	}
	
	/* Add any turn servers we may have */
	info("sft: call(%p): adding %d TURN servers\n", call, turnc);
	for (i = 0; i < turnc; ++i)
		ecall_add_turnserver(ecall, &turnv[i]);

	icall = ecall_get_icall(ecall);
	mem_deref(call->icall);
	call->icall = icall;

	icall_set_callbacks(icall,
			    icall_send_handler,
			    NULL, // icall_sft_handler,
			    icall_start_handler, 
			    icall_answer_handler,
			    NULL, //icall_media_estab_handler,
			    icall_audio_estab_handler,
			    icall_datachan_estab_handler,
			    icall_media_stopped_handler,
			    NULL, // group_changed_handler
			    NULL, // leave_handler
			    icall_close_handler,
			    NULL, // metrics_handler
			    icall_vstate_handler,
			    icall_audiocbr_handler,
			    NULL, // muted_changed_handler
			    icall_quality_handler,
			    NULL, // norelay_handler
			    NULL, // req_clients_handler
			    NULL, // audio_level_handler
			    NULL, // new_epoch_handler
			    call);
	ICALL_CALL(icall, set_media_laddr, &g_sft->mediasa);

 out:
	return err;
}

static uint32_t regen_lssrc(uint32_t old_ssrc)
{
	uint32_t lssrc;

	/* Generate a new local ssrc that is DIFFERENT,
	 * to what we already have...
	 */
	
	do {
		lssrc = rand_u32();
	}
	while(lssrc == 0 || lssrc == old_ssrc);

	return lssrc;
}

static bool exist_group_ssrc(struct call *call, uint32_t ssrc)
{
	struct group *group = call->group;
	bool found = false;
	struct le *le;

	if (!group)
		return false;
	
	le = group->calll.head;
	while(!found && le) {
		struct call *rcall = le->data;

		found = ssrc == rcall->video.ssrc;
		le = le->next;
	}

	return found;
}

static int ver2vel(const char *ver, struct ver_elem *vel)
{
	char *vactual;
	char *vstr;
	char *v;
	int err;

	err = str_dup(&vactual, ver);
	if (err)
		return err;

	vstr = vactual;
	v = strsep(&vstr, ".");
	vel->major = v ? atoi(v) : -1;
	v = strsep(&vstr, ".");
	vel->minor = v ? atoi(v) : -1;
	if (!vstr)
		vel->build = -1;
	else {
		if (streq(vstr, "local"))
			vel->build = 999;
		else
			vel->build = atoi(vstr);
	}

	//info("ver: %s to vel: %d.%d.%d\n",
	//     ver, vel->major, vel->minor, vel->build);

	mem_deref(vactual);

	return 0;
}


static int alloc_call(struct call **callp, struct sft *sft,
		      const char *toolver,
		      struct zapi_ice_server *turnv, size_t turnc,
		      struct group *group,
		      const char *userid, const char *clientid,
		      const char *callid, const char *sessid,
		      bool selective_audio, bool selective_video,
		      int astreams, int vstreams,
		      bool locked)
{
	struct call *call = NULL;
	size_t i;
	uint32_t ssrc = 0;
	int err = 0;

	if (!callp)
		return EINVAL;

	call = mem_zalloc(sizeof(*call), call_destructor);
	if (!call) {
		err = ENOMEM;
		goto out;
	}
	if (toolver) {
		ver2vel(toolver, &call->ver);
	}

	SFTLOG(LOG_LEVEL_INFO, "toolver: %s callid: %s sessid: %s sel_audio: %d/%d sel_video: %d/%d\n",
	       call, toolver, callid, sessid,
	       selective_audio, astreams, selective_video, vstreams);

	call->active = true;
	str_dup(&call->userid, userid);
	str_dup(&call->clientid, clientid);
	str_dup(&call->callid, callid);
	str_dup(&call->sessid, sessid);
	call->sft = sft;
	if (group)
		call->group = mem_ref(group);
	err = lock_alloc(&call->lock);
	if (err)
		goto out;

#if USE_RTX
	err = jb_alloc(&call->video.jb, VIDEO_JBUF_MIN, VIDEO_JBUF_MAX);
	if (err)
		goto out;
#endif

	call->video.select.mode = SELECT_MODE_LIST;

	if (call->issft || (call->ver.major > 0 && call->ver.major < 10)) {
		SFTLOG(LOG_LEVEL_INFO, "using legacy ssrcv generation\n", call);
	}
	else {
		/* generate a "fake" video ssrc,
		 * since we will have multiple ssrcs
		 * for quality purposes
		 */
		do {
			ssrc = regen_lssrc(ssrc);
		} while(exist_group_ssrc(call, ssrc));
		call->video.ssrc = ssrc;
	}

	if (turnc > 0) {
		call->turnv = mem_zalloc(turnc * sizeof(*turnv), NULL);
		if (!call->turnv) {
			err = ENOMEM;
			goto out;
		}

		for (i = 0; i < turnc; ++i) {
			call->turnv[i] = turnv[i];
		}
		call->turnc = turnc;
	}

	call->audio.is_selective = selective_audio;
	call->audio.ssrcc = selective_audio ? astreams : 0;
	/* Level is in -dB, so start at silence rather than 0 (loudest),
	 * until we receive audio level extensions from the client
	 */
	call->audio.level = AUDIO_LEVEL_ABS_SILENCE;

	call->twcc.seqno = -1;
	call->twcc.resync_seq = -1;
	call->video.is_selective = selective_video;
	call->video.ssrcc = selective_video ? vstreams : 0;

	lock_alloc(&call->twcc.lock);
	
	tmr_init(&call->tmr_setup);
	tmr_init(&call->tmr_conn);
	tmr_init(&call->tmr_ping);
	tmr_init(&call->tmr_streams);
	tmr_init(&call->tmr_rr);
	tmr_init(&call->tmr_fir);

	if (locked)
		lock_write_get(sft->lock);
	if (group) {
		dict_add(sft->calls, callid, call);
		//mem_deref(call); /* call is now owned by dictionary */
		sft->stats.call_cnt++;
		append_group(group, call);
	}
	if (locked)
		lock_rel(sft->lock);

 out:
	if (err) {
		mem_deref(call);
	}
	else {
		*callp = call;
	}
	return err;

}


static void setup_timeout_handler(void *arg)
{
	struct call *call = arg;

	info("call(%p): setup_timeout_handler\n", call);
	      
	ICALL_CALL(call->icall, end);
}


static int start_icall(struct call *call)
{
	struct ecall *ecall;
	int err;

	if (call->icall)
		call->icall = mem_deref(call->icall);
	
	err = alloc_icall(call,
			  call->turnv, call->turnc,
			  call->group->id,
			  false);
	if (err) {
		goto out;
	}
	
	SFTLOG(LOG_LEVEL_INFO,
	       "starting icall: %p\n",
	       call, call->icall);

	ecall = (struct ecall *)call->icall;
	
	err = ecall_set_sessid(ecall, call->sessid);
	if (err) {
		SFTLOG(LOG_LEVEL_WARN,
		       "set_sessid failed on icall: %p (%m)\n",
		       call, call->icall, err);
		goto out;
	}						

	ecall_set_propsync_handler(ecall, ecall_propsync_handler);
	ecall_set_ping_handler(ecall, ecall_ping_handler);
	
	err = ICALL_CALLE(call->icall,
			  set_video_send_state,
			  ICALL_VIDEO_STATE_STARTED);
	if (err) {
		SFTLOG(LOG_LEVEL_WARN,
		       "send_video_send_state failed on icall: %p (%m)\n",
		       call, call->icall, err);
		goto out;
	}

	err = ICALL_CALLE(call->icall, start,
			  ICALL_CALL_TYPE_VIDEO,
			  true, false);
	if (err) {
		SFTLOG(LOG_LEVEL_WARN,
		       "start failed on icall: %p (%m)\n",
		       call, call->icall, err);
		goto out;
	}

	tmr_start(&call->tmr_setup, TIMEOUT_SETUP,
		  setup_timeout_handler, call);

 out:
	return err;
}

static int new_call(struct call *call, void *arg)
{
	struct http_conn *hc = arg;
	int err;

	SFTLOG(LOG_LEVEL_INFO, "sft_tuple=%J(cid=%u)\n", call, &call->sft_tuple, call->sft_cid);
		
	call->hconn = mem_ref(hc);
	err = start_icall(call);

	return err;
}


static void deauth_call(struct call *call, bool reset_estab)
{
	struct le *le;

	LIST_FOREACH(&call->partl, le) {
		struct participant *part = le->data;
		struct participant *lpart;
		
		if (!part)
			continue;

		part->auth = false;
		lpart = call2part(part->call, call->userid, call->clientid);
		if (lpart) {
			list_flush(&lpart->authl);
		}
	}
	if (reset_estab)
		call->dc_estab = false;
}

static int restart_call(struct call *call, void *arg)
{
	struct http_conn *hc = arg;
	struct group *group;
	int err = 0;

	SFTLOG(LOG_LEVEL_INFO, "\n", call);
	
	call->hconn = mem_deref(call->hconn);
	call->hconn = mem_ref(hc);
	
	deauth_call(call, true);
	tmr_cancel(&call->tmr_conn);

	call->video.started = false;

	/* We want to move this call to the end of the list,
	 * so it loses its KG privilage on the clients
	 */
	list_unlink(&call->group_le);
	err = ecall_restart((struct ecall *)call->icall,
			    ICALL_CALL_TYPE_VIDEO, false);
	if (err)
		return err;

	/* Re-add the call to the group, at the end of the list */
	group = call->group;
	if (group) {
		call->part_ix = group->part_ix++;
		list_append(&group->calll, &call->group_le, call);
	}

	return 0;
}


static int recreate_call(struct call *call, void *arg)
{
	struct http_conn *hc = arg;

	SFTLOG(LOG_LEVEL_INFO, "\n", call);
	
	call->mf = NULL;

	call->hconn = mem_deref(call->hconn);
	call->hconn = mem_ref(hc);

	deauth_call(call, true);

	//call->video.hi.ssrc = 0;
	//call->video.lo.ssrc = 0;
	
	start_icall(call);

	return 0;
}

static bool print_group_handler(char *key, void *val, void *arg)
{
	struct group *group = val;
	struct le *le;

	info("group(%p): groupid=%s calls:%d\n",
	     group, group->id, list_count(&group->calll));

	LIST_FOREACH(&group->calll, le) {
		struct call *call = le->data;

		info("\tcall(%p): callid=%s\n", call, call->callid);
	}

	return false;
}

static bool print_call_handler(char *key, void *val, void *arg)
{
	struct call *call = val;

	info("call(%p): callid:%s group=%p(%s)\n",
	     call, call->callid,
	     call->group,
	     call->group ? call->group->id : "?");

	return false;
}

static void http_stats_handler(struct http_conn *hc,
			     const struct http_msg *msg,
			     void *arg)
{
	struct sft *sft = arg;
	char *url = NULL;
	struct mbuf *mb = NULL;
	char *stats = NULL;
	uint64_t now;
	int err = 0;;

	pl_strdup(&url, &msg->path);
	info("http_stats_req: URL=%s\n", url);

#if 1
	if (streq(url, "/debug")) {
		lock_write_get(sft->lock);

		info("Calls in list: %d\n", (int)dict_count(sft->groups));
		dict_apply(sft->groups, print_group_handler, NULL);
		info("Parts in list: %d\n", (int)dict_count(sft->calls));
		dict_apply(sft->calls, print_call_handler, NULL);
		http_creply(hc, 200, "OK", "text/plain", "Debug\n");

		lock_rel(sft->lock);

		mem_debug();

		goto out;
	}
#endif
	
	if (!streq(url, "/metrics")) {
		err = ENOENT;
		goto out;
	}

	mb = mbuf_alloc(512);
	now = tmr_jiffies();

	lock_write_get(sft->lock);	

	mbuf_printf(mb, "# HELP sft_uptime "
		    "Uptime in [seconds] of the SFT service\n");
	mbuf_printf(mb, "# TYPE sft_uptime counter\n");
	mbuf_printf(mb, "sft_uptime %llu\n", (now - g_sft->start_ts)/1000);
	mbuf_printf(mb, "\n");

	mbuf_printf(mb, "# HELP sft_build_info "
		    "Build information\n");
	mbuf_printf(mb, "# TYPE sft_build_info gauge\n");
	mbuf_printf(mb, "sft_build_info{version=\"%s\"} 1\n", SFT_VERSION);
	mbuf_printf(mb, "\n");
	
	mbuf_printf(mb, "# HELP sft_participants "
		    "Current number of participants\n");
	mbuf_printf(mb, "# TYPE sft_participants gauge\n");
	mbuf_printf(mb, "sft_participants %zu\n", dict_count(sft->calls));
	mbuf_printf(mb, "\n");

	mbuf_printf(mb, "# HELP sft_calls Current number of calls\n");
	mbuf_printf(mb, "# TYPE sft_calls gauge\n");
	mbuf_printf(mb, "sft_calls %zu\n", dict_count(sft->groups));
	mbuf_printf(mb, "\n");

	mbuf_printf(mb, "# HELP sft_participants_total "
		    "Total number of participants\n");
	mbuf_printf(mb, "# TYPE sft_participants_total counter\n");
	mbuf_printf(mb, "sft_participants_total %llu\n", sft->stats.call_cnt);
	mbuf_printf(mb, "\n");

	mbuf_printf(mb, "# HELP sft_calls_total Total number of calls\n");
	mbuf_printf(mb, "# TYPE sft_calls_total counter\n");
	mbuf_printf(mb, "sft_calls_total %llu\n", sft->stats.group_cnt);
	mbuf_printf(mb, "\n");

	lock_rel(sft->lock);

	mb->pos = 0;
	mbuf_strdup(mb, &stats, mb->end);
	http_creply(hc, 200, "OK", "text/plain", "%s", stats);

 out:
	mem_deref(stats);
	mem_deref(mb);
	mem_deref(url);

	if (err)
		http_ereply(hc, 400, "Bad request");
}

static struct call *find_provisional(struct sft *sft, const char *provid)
{
	struct call *call;
	
	call = dict_lookup(sft->provisional.calls, provid);

	return call;
}

static void split_tuple(struct call *call, const char *tuple)
{
	char *tp;
	char *c;
	int err;

	err = str_dup(&tp, tuple);
	if (err)
		return;
	
	c = strrchr(tp, '/');

	if (c && str_len(c) > 1) {		
		call->sft_cid = (uint16_t)atoi(&c[1]);
	}
	else {
		call->sft_cid = 0;
		info("split_tuple: no cid\n");
	}

	/* Truncate the sft_tuple at the cid */
	if (c) {
		*c = '\0';
		sa_decode(&call->sft_tuple, tp, str_len(tp));
		info("split_tuple: decoding tuple: %s --> %J\n", tp, &call->sft_tuple);
	}

	mem_deref(tp);
}

static struct call *federate_request(struct group *group,
				     struct mbuf *mb,
				     const char *convid)
{
	struct econn_message *cmsg = NULL;
	struct call *call = NULL;
	char *srcid;
	char *dstid;
	int err = 0;

	if (!group)
		return NULL;

	err = econn_message_decode(&cmsg, 0, 0,
				   (const char *)mbuf_buf(mb),
				   mbuf_get_left(mb));
	if (err) {
		warning("federate_request: group(%p): failed to decode "
			"econn message: %b\n",
			group, mbuf_buf(mb), mbuf_get_left(mb));
		goto out;
	}

	if (!convid) {
		convid = cmsg->sessid_sender;
	}

	switch(cmsg->msg_type) {
	case ECONN_CONF_CONN:
		srcid = cmsg->src_userid;
		dstid = cmsg->dest_userid;

		info("federate_request: CONF_CONN-%s "
		     "convid=%s srcid=%s dstid=%s\n",
		     cmsg->resp ? "resp" : "req", convid, srcid, dstid);

		if (cmsg->resp) {
			lock_write_get(g_sft->lock);
			call = dict_lookup(g_sft->calls, dstid);
			if (call)
				str_dup(&call->federate.dstid, srcid);
			lock_rel(g_sft->lock);
		}
		else {
			lock_write_get(g_sft->lock);
			call = find_provisional(g_sft, convid);

			if (!call) {
				warning("federate_request: provisional call: "
					"%s not found\n",
					convid);
				err = ENOSYS;
				lock_rel(g_sft->lock);				
				goto out;
			}
			call->callid = mem_deref(call->callid);
			call->callid = make_callid("sft", convid, srcid);

			dict_add(g_sft->calls, call->callid, call);
			dict_remove(g_sft->provisional.calls, convid);
			call->isprov = false;

			str_dup(&call->federate.dstid, srcid);

			if (!call->group) {
				call->group = mem_ref(group);
				append_group(group, call);
			}
			lock_rel(g_sft->lock);
		}
		if (!call) {
			warning("federate_request: no call found\n");
			err = ENOSYS;
			goto out;
		}
		/* Both SFTs know each other's call id now */
		sft_ping_start(call);
		sft_streams_start(call);
		ecall_confmsg_handler(NULL, cmsg, call);
		break;

	case ECONN_PING:
		dstid = cmsg->dest_userid;

		lock_write_get(g_sft->lock);
		call = dict_lookup(g_sft->calls, dstid);
		lock_rel(g_sft->lock);
		if (!call) {
			info("federate_request: PING-%s for unknown call: %s\n",
			     cmsg->resp ? "resp" : "req", dstid);
			err = ENOSYS;
			goto out;
		}
		sft_ping_recv(call, cmsg->resp);
		break;

	case ECONN_CONF_PART:
		dstid = cmsg->dest_userid;

		info("federate_request: CONF_PART-%s convid=%s dstid=%s\n",
		     cmsg->resp ? "resp" : "req", convid, dstid);
		lock_write_get(g_sft->lock);
		call = dict_lookup(g_sft->calls, dstid);		
		lock_rel(g_sft->lock);
		if (!call) {
			warning("federate_request: cannot find call: %s\n",
				dstid);
			err = ENOSYS;
			goto out;
		}
		ecall_confmsg_handler(NULL, cmsg, call);
		break;

	case ECONN_SETUP:
		lock_write_get(g_sft->lock);
		call = find_provisional(g_sft, convid);
		lock_rel(g_sft->lock);
		info("federate_request: SETUP-%s convid=%s call=%p\n",
		     cmsg->resp ? "resp" : "req", convid, call);
		if (call) {
			if (cmsg->resp) {
				dict_add(g_sft->calls, call->callid, call);
				dict_remove(g_sft->provisional.calls, convid);
				if (call->sft_cid) {
					send_conf_conn(call, false, convid,
						       call->callid,
						       call->callid);
				}
			}
			else {
				warning("sft: provisional call: %s "
					"already exists\n", convid);
				call = NULL;
				err = EALREADY;
				goto out;
			}
		}
		else {
			err = alloc_call(&call, g_sft,
					 NULL,
					 NULL, 0,
					 NULL,
					 "prov", "_",
					 convid, cmsg->sessid_sender,
					 false, false,
					 NUM_RTP_STREAMS, NUM_RTP_STREAMS,
					 true);
			if (err) {
				warning("federate_request: failed to "
					"alloc_call: %m\n", err);
				goto out;
			}

			call->issft = true;
			call->isprov = true;
			call->federate.tc = group->federate.tc;
			
			if (cmsg->u.setup.sft_tuple) {
				split_tuple(call, cmsg->u.setup.sft_tuple);
				info("federate_request(%p): setting call: %p "
				     "sft_tuple=%J sft_cid=%u\n",
				     group, call,
				     &call->sft_tuple, call->sft_cid);
				if (call->sft_cid && call->federate.tc) {
					turnconn_add_cid(call->federate.tc,
							 call->sft_cid);
				}
			}
			if (cmsg->u.setup.url) {
				call->federate.url =
					mem_deref(call->federate.url);
				str_dup(&call->federate.url, cmsg->u.setup.url);
			}

			if (0 == call->sft_cid) {
				err = alloc_icall(call, NULL, 0, convid, true);
				if (err) {
					warning("sft: failed to alloc icall: %m\n",
						err);
					goto out;
				}
			}
			lock_write_get(g_sft->lock);
			err = dict_add(g_sft->provisional.calls,
				       convid, call);
			lock_rel(g_sft->lock);
			if (err) {
				warning("sft_req_handler: failed to "
					"add provisional: %m\n", err);
				goto out;
			}

			/* call is now owned by provsional calls dictionary */
			mem_deref(call);
			info("add_provisional(%p): refs=%u\n",
			     call, mem_nrefs(call));

			if (0 == call->sft_cid) {
				info("federate_request: icall SETUP-%s: %s\n",
				     cmsg->resp ? "Resp" : "Req",
				     cmsg->u.setup.sdp_msg);

				ecall_msg_recv((struct ecall *)call->icall,
					       0, 0,
					       "prov",
					       "_",
					       cmsg);
			}
			else {
				struct econn_message rmsg;
				char ltup[256];
				uint16_t lcid;
				char *rstr;

				lcid = turnconn_lcid(group->federate.tc);
				if (lcid) {
					re_snprintf(ltup, sizeof(ltup), "%s/%u",
						    group->federate.relay_str, lcid);
				}
				else {
					re_snprintf(ltup, sizeof(ltup), "%s",
						    group->federate.relay_str);
				}
			
				err = econn_message_init(&rmsg, ECONN_SETUP, convid);
				if (err)
					goto out;

				rmsg.resp = true;
				rmsg.u.setup.props = cmsg->u.setup.props;
				rmsg.u.setup.sft_tuple = ltup;

				err = econn_message_encode(&rstr, &rmsg);
				if (err)
					goto out;

				tc_send(group->federate.tc,
					&call->sft_tuple, call->sft_cid,
					(uint8_t *)rstr, str_len(rstr));

				mem_deref(rstr);
			}
		}
		break;

	case ECONN_HANGUP:
		srcid = cmsg->src_userid;
		dstid = cmsg->dest_userid;

		info("federate_request: HANGUP-%s "
		     "convid=%s srcid=%s dstid=%s\n",
		     cmsg->resp ? "resp" : "req", convid, srcid, dstid);

		lock_write_get(g_sft->lock);
		call = dict_lookup(g_sft->calls, dstid);
		if (call)
			call_close_handler(call, false);
		lock_rel(g_sft->lock);
		break;

	case ECONN_PROPSYNC:
		srcid = cmsg->src_userid;
		dstid = cmsg->dest_userid;

		info("federate_request: PROPSYNC-%s "
		     "convid=%s srcid=%s dstid=%s\n",
		     cmsg->resp ? "resp" : "req", convid, srcid, dstid);

		lock_write_get(g_sft->lock);
		call = dict_lookup(g_sft->calls, dstid);
		lock_rel(g_sft->lock);
		if (call)
			ecall_propsync_handler(NULL, cmsg, call);
		break;

	case ECONN_CONF_STREAMS:
		dstid = cmsg->dest_userid;

		info("federate_request: CONF_STREAMS-%s convid=%s dstid=%s\n",
		     cmsg->resp ? "resp" : "req", convid, dstid);
		lock_write_get(g_sft->lock);
		call = dict_lookup(g_sft->calls, dstid);
		lock_rel(g_sft->lock);
		if (!call) {
			warning("federate_request: cannot find call: %s\n",
				dstid);
			err = ENOSYS;
			goto out;
		}
		
		ecall_confstreams_handler(NULL, cmsg, call);
		break;

	default:
		err = ENOENT;
		break;
	}

 out:
	if (err)
		mem_deref(call);
	mem_deref(cmsg);

	return err ? NULL : call;
}

static void sft_req_handler(struct http_conn *hc,
			    const struct http_msg *msg,
			    void *arg)
{
	char *url = NULL;
	struct call *call = NULL;
	int err = 0;
	char *paths[2];
	int n;
	char *convid = NULL;
	char *body = NULL;
	const struct http_hdr *origin;

	pl_strdup(&url, &msg->path);
	info("sft_req_handler: URL=%s\n", url);

	if (streq(url, "/debug")) {
		info("sft_req_handler: DEBUG\n");
		goto out;
	}

	n = split_paths(url, paths, ARRAY_SIZE(paths));
	if (n != 2) {
		warning("sft: path missmatch expecting 2 got %d\n", n);
		err = EINVAL;
		goto bad_req;
	}

	convid = paths[1];
	if (msg->mb)
		body = (char *)mbuf_buf(msg->mb);

	if (!body) {
		err = ENOSYS;
		goto bad_req;
	}

	call = federate_request(NULL, msg->mb, convid);
	if (!call) {
		err = EPROTO;
		goto out;
	}

	origin = http_msg_xhdr(msg, "Origin");
	if (origin) {
		call->origin_url = mem_deref(call->origin_url);
		pl_strdup(&call->origin_url, &origin->val);
	}

 out:
 bad_req:
	mem_deref(url);
	if (err) {
		mem_deref(call);
		http_ereply(hc, 400, "Bad request");
	}
	else
		http_creply(hc, 200, "OK", "text/plain", "All good\n");
}

static bool is_blacklisted(const char *ver, struct list *cbl)
{
	struct ver_elem bver;
	bool found = false;
	struct le *le;

	//info("is_blacklisted: ver=%s cbl=%p head=%p\n", ver, cbl, cbl->head);

	if (!ver || !cbl || !cbl->head)
		return false;

	ver2vel(ver, &bver);

	/* Never blacklist master builds which have version 0.0.x */
	if (bver.major == 0 && bver.minor == 0)
		return false;
	
	for(le = cbl->head; !found && le; le = le->next) {
		struct ver_elem *vel = le->data;

		//info("is_blacklisted: lt:%d %d.%d.%d\n", vel->lessthan, vel->major, vel->minor, vel->build);
		if (vel->lessthan) {
			found = bver.major < vel->major;
			if (found)
				continue;
			
			if (bver.major == vel->major) {
				found = bver.minor < vel->minor;
				if (found)
					continue;
				
				if (bver.minor == vel->minor)
					found = bver.build < vel->build;
			}
		}
		else {
			found = bver.major == vel->major
			     && bver.minor == vel->minor
			     && bver.build == vel->build;
		}
	}

	//info("is_blacklisted: %d.%d.%d %s\n", bver.major, bver.minor, bver.build, found ? "YES" : "NO");
	
	return found;
}

static int reply_connerror(struct http_conn *hc, struct econn_message *msg,
			   enum econn_confconn_status conn_status)
{
	struct econn_message *rmsg;
	char *rstr;
	int err;

	rmsg = econn_message_alloc();
	if (!rmsg)
		return ENOMEM;

	econn_message_init(rmsg, ECONN_CONF_CONN, msg->sessid_sender);
	rmsg->u.confconn.status = conn_status;

	err = econn_message_encode(&rstr, rmsg);
	if (err) {
		warning("reply_connerror: failed to encode message: %m\n", err);
		return err;
	}

	http_creply(hc, 200, "OK", "application/json", "%s", rstr);

	mem_deref(rstr);
	mem_deref(rmsg);

	return 0;
}

static int reply_msg(struct http_conn *hc, struct econn_message *msg)
{
	struct econn_message *cmsg = NULL;
	char *rstr = NULL;
	int err;

	cmsg = econn_message_alloc();
	if (!cmsg)
		return ENOMEM;

	err = econn_message_init(cmsg, ECONN_CONF_CONN, msg->sessid_sender);
	if (err)
		goto out;

	cmsg->resp = true;
	str_ncpy(cmsg->src_userid, SFT_USERID, sizeof(cmsg->src_userid));
	str_ncpy(cmsg->src_clientid, SFT_USERID, sizeof(cmsg->src_clientid));
	cmsg->u.confconn.status = ECONN_CONFCONN_OK;

	err = econn_message_encode(&rstr, cmsg);
	if (err) {
		warning("reply_msg: failed to encode message: %m\n", err);
		goto out;
	}

	http_creply(hc, 200, "OK", "application/json", "%s", rstr);

 out:
	mem_deref(cmsg);
	mem_deref(rstr);

	return err;
}


static int update_call(struct call *call, void *arg)
{
	struct econn_message *cmsg = arg;

	SFTLOG(LOG_LEVEL_INFO, "\n", call);

	call_setup_wait_dc(call);

	ICALL_CALLE(call->icall, msg_recv, 0, 0,
		    cmsg->src_userid, cmsg->src_clientid,
		    cmsg);

	return 0;
}

static int turn_chan_hdr_decode(struct turn_chan_hdr *hdr, struct mbuf *mb)
{
	if (!hdr || !mb)
		return EINVAL;

	if (mbuf_get_left(mb) < sizeof(*hdr))
		return ENOENT;

	hdr->nr  = ntohs(mbuf_read_u16(mb));
	hdr->len = ntohs(mbuf_read_u16(mb));

	return 0;
}

static bool tc_recv_handler(struct sa *src, struct mbuf *mb, void *arg)
{
	struct group *group = arg;
	struct stun_unknown_attr ua;
	struct stun_msg *msg = NULL;
	struct turn_chan_hdr hdr;
	int err = 0;

#if DEBUG_PACKET
	info("group(%p): tc_recv_handler: tc=%p src=%J "
	     "data(%zu bytes)=\n%w\n",
	     group, group->federate.tc, src,
	     mbuf_get_left(mb), mbuf_buf(mb), mbuf_get_left(mb));
#endif
	if (stun_msg_decode(&msg, mb, &ua)) {
		uint8_t *b;
		
		err = turn_chan_hdr_decode(&hdr, mb);
		if (err)
			goto out;

		if (mbuf_get_left(mb) < hdr.len)
			goto out;

		/* Is this a RTP packet? */
		b = mbuf_buf(mb);
		if (b[0] > 127) {
			struct rtp_header rtp;
			size_t pos;
			struct call *call;
			bool found = false;
			struct le *le = group->calll.head;

			pos = mb->pos;
			err = rtp_hdr_decode(&rtp, mb);
			if (!err) {
				mb->pos = pos;

				while(!found && le) {
					call = le->data;
					le = le->next;
				
					found = call->issft &&
						exist_ssrc(call, group->sft.ishost,
							   rtp.ssrc,
							   RTP_STREAM_TYPE_ANY);
				}
				if (found) {
					reflow_rtp_recv(mb, call);
					return true;
				}
#if DEBUG_PACKET
				else {
					warning("tc_recv(%p): ssrc: %u not found for call\n", call, rtp.ssrc);
				}
#endif
			}
		}
		else {
			info("tc_recv: signalling on group: %p\n", group);
			federate_request(group, mb, NULL);
		}
		
		return true;
	}

 out:
	mem_deref(msg);

	return false;
}


static void tc_estab_handler(struct turn_conn *tc,
			     const struct sa *relay_addr,
			     const struct sa *mapped_addr,
			     const struct stun_msg *msg, void *arg)
{
	struct group *group = arg;
	struct le *le;

	info("group(%p): tc_estab_handler: tc=%p(%p) established: r=%J m=%J\n",
	     group, group->federate.tc, tc, relay_addr, mapped_addr);

	sa_cpy(&group->federate.relay_addr, relay_addr);

	re_snprintf(group->federate.relay_str,
		    sizeof(group->federate.relay_str),
		    "%J", relay_addr);

	group->federate.isready = true;

	udp_register_helper(&group->federate.uh, tc->us_turn,
			    LAYER_STUN - 1,
			    NULL, tc_recv_handler, group);

	le = group->federate.pendingl.head;
	while(le) {
		struct pending_msg *pm = le->data;
		struct econn_message *cmsg;
		int err = 0;

		le = le->next;
		
		err = econn_message_decode(&cmsg, 0, 0,
					   pm->msg, str_len(pm->msg));
		if (err)
			continue;

		if (cmsg->msg_type == ECONN_SETUP) {
			cmsg->u.setup.sft_tuple =
				mem_deref(cmsg->u.setup.sft_tuple);

			cmsg->u.setup.sft_tuple = sft_tuple(pm->call, group);
			info("call(%p): postponed sft_tuple=%s\n", pm->call, cmsg->u.setup.sft_tuple);
		}
		send_sft_msg(pm->call, cmsg, 0);

		mem_deref(cmsg);
		mem_deref(pm);
	}
}

static void tc_data_handler(struct turn_conn *tc, const struct sa *src,
			     struct mbuf *mb, void *arg)
{
	struct group *group = arg;
	
	info("group(%p): tc_data_handler: tc=%p(%p) src=%J "
	     "data(%zu bytes)=\n%w\n",
	     group, group->federate.tc, tc, src,
	     mbuf_get_left(mb), mbuf_buf(mb), mbuf_get_left(mb));
}

static void tc_err_handler(int err, void *arg)
{
	struct group *group = arg;
	struct le *le;
	
	info("group(%p): tc_error_handler: tc=%p err=%m\n",
	     group, group->federate.tc, err);

	le = group->federate.pendingl.head;
	while(le) {
		struct pending_msg *pm = le->data;

		le = le->next;

		send_sft_msg(pm->call, NULL, 500);
		mem_deref(pm);
	}

	group->federate.tc = mem_deref(group->federate.tc);
}



static void http_req_handler(struct http_conn *hc,
			     const struct http_msg *msg,
			     void *arg)
{
	struct sft *sft = arg;
	struct econn_message *cmsg = NULL;
	char *paths[2];
	char *url;
	char *params;
	char *convid = NULL;
	char *userid = NULL;
	char *clientid = NULL;
	char *callid = NULL;
	struct group *group = NULL;
	bool group_created = false;
	struct call *call = NULL;
	const struct sa *sa;
	char *toolver;
	char *user;
	char *cred;
	enum zrest_state auth_state;
	char *body = NULL;
	struct zapi_ice_server *turnv;
	size_t turnc;
	int n;
	enum econn_confconn_status errcode = ECONN_CONFCONN_OK;
	int err = 0;

	pl_strdup(&url, &msg->path);
	pl_strdup(&params, &msg->prm);

	sa = http_conn_peer(hc);
	info("sft: incoming HTTP from: %J URL=%s\n", sa, url);
	
	n = split_paths(url, paths, ARRAY_SIZE(paths));
	if (n != 2) {
		warning("sft: path missmatch expecting 2 got %d\n", n);
		err = EINVAL;
		goto bad_req;
	}

	convid = paths[1];

	if (streq(convid, "status")) {
		http_creply(hc, 200, "OK", "text/plain", "Debug\n");
		goto out;
	}

	if (streq(convid, "url")) {
		http_creply(hc, 200, "OK", "text/plain",
			    "%s\r\n", avs_service_url());
		goto out;
	}	

	if (msg->mb)
		body = (char *)mbuf_buf(msg->mb);

	if (!body) {
		err = ENOSYS;
		goto bad_req;
	}

	err = econn_message_decode(&cmsg, 0, 0, body, mbuf_get_left(msg->mb));
	if (err)
		goto bad_req;

	userid = cmsg->src_userid;
	clientid = cmsg->src_clientid;
	callid = make_callid(convid, userid, clientid);
	call = find_call(sft, callid);
	group = find_group(sft, convid);

	info("sft: req for %s.%s [%s] for convid=%s %H\n",
	     userid, clientid, callid, convid, econn_message_brief, cmsg);

	if (call) {
		switch(cmsg->msg_type) {
		case ECONN_SETUP:
		case ECONN_UPDATE:			
			if (!cmsg->resp) {
				SFTLOG(LOG_LEVEL_WARN,
				       "only SETUP responses handled\n",
				       call);
				err = EINVAL;
				goto bad_req;
			}

			/* If call is in updating state, it means
			 * we need to convert client's UPDATE to a SETUP
			 */
			if (call->update) {
				cmsg->msg_type = ECONN_SETUP;
				call->update = false;
			}

			err = assign_task(call, update_call, cmsg, true);
			if (err) {
				SFTLOG(LOG_LEVEL_WARN,
				       "assign_task failed\n", call);
				goto bad_req;
			}
				
			err = reply_msg(hc, cmsg);
			if (err) {
				SFTLOG(LOG_LEVEL_WARN,
				       "reply_msg failed\n", call);
				goto bad_req;
			}
			break;

		case ECONN_CONF_CONN:			
			toolver = cmsg->u.confconn.toolver;
			info("sft: incoming request for updating call "
			     "from client with toolver: %s\n", toolver);
			if (is_blacklisted(toolver, &sft->cbl)) {
				warning("sft: client version: %s is blacklisted\n", toolver);
				err = reply_connerror(hc, cmsg,
						      ECONN_CONFCONN_REJECTED_BLACKLIST);
				goto out;
			}

			user = cmsg->u.confconn.sft_username;
			cred = cmsg->u.confconn.sft_credential;
			if (!avs_service_use_auth()) {
				auth_state = ZREST_OK;
			}
			else {
				auth_state = ZREST_UNAUTHORIZED;
				if (user && cred) {
					auth_state = zrest_authenticate(user, cred);
				}				
			}

			switch (auth_state) {
			case ZREST_OK:
			case ZREST_JOIN:
				break;

			case ZREST_EXPIRED:
				errcode = ECONN_CONFCONN_REJECTED_AUTH_EXPIRED;
				break;
				       
			default:
				errcode = ECONN_CONFCONN_REJECTED_AUTH_INVALID;
				break;					
			}

			if (errcode) {			
				err = reply_connerror(hc, cmsg, errcode);
				goto out;
			}

			if (cmsg->u.confconn.update) {
				info("sft: restarting call: %p\n", call);

				assign_task(call, restart_call, hc, true);
			}
			else {
				info("sft: recreating call: %p\n", call);

				/* We want to move this call to the end of the list,
				 * so it loses its KG privilage on the clients
				 */
				list_unlink(&call->group_le);

				if (!call->group) {
					err = ENOENT;
					goto out;
				}
				/* Re-add the call to the group, at the end of the list */
				if (call->group) {
					call->part_ix = call->group->part_ix++;
					list_append(&call->group->calll, &call->group_le, call);
				}
				
				assign_task(call, recreate_call, hc, true);
			}
			break;

		default:
			break;
		}
	}
	else {
		const char *sft_url;
		const char *sft_tuple;

		if (avs_service_is_draining()) {
			err = ESHUTDOWN;
			goto bad_req;
		}
		
		if (pl_strcmp(&msg->met, "POST") != 0) {
			err = EINVAL;
			goto bad_req;
		}

		if (cmsg->msg_type != ECONN_CONF_CONN) {
			err = EINVAL;
			goto bad_req;
		}

		if (!avs_service_use_auth()) {
			auth_state = ZREST_OK;
		}
		else {
			user = cmsg->u.confconn.sft_username;
			cred = cmsg->u.confconn.sft_credential;
			auth_state = ZREST_UNAUTHORIZED;
			if (user && cred) {
				auth_state = zrest_authenticate(user, cred);
			}
		}

		toolver = cmsg->u.confconn.toolver;
		sft_url = cmsg->u.confconn.sft_url ?
			cmsg->u.confconn.sft_url : "LOCAL",
		sft_tuple = cmsg->u.confconn.sft_tuple ?
			cmsg->u.confconn.sft_tuple : "LOCAL";

		info("sft: incoming request for new call from toolver: %s "
		     "sft_url=%s sft_tuple=%s\n",
		     toolver, sft_url, sft_tuple);
		
		if (is_blacklisted(toolver, &sft->cbl)) {
			warning("sft: client version: %s is blacklisted\n",
				toolver);
			err = reply_connerror(hc, cmsg,
					      ECONN_CONFCONN_REJECTED_BLACKLIST);
			goto out;
		}

		if (!group) {
			struct zapi_ice_server turn = {
				.url = "",
				.username = "",
				.credential = ""
			};
			bool isfederated = false;
			const char *turl;
			
			switch(auth_state) {
			case ZREST_OK:
				break;

			case ZREST_JOIN:
				errcode = ECONN_CONFCONN_REJECTED_AUTH_CANTSTART;
				break;

			case ZREST_EXPIRED:
				errcode = ECONN_CONFCONN_REJECTED_AUTH_EXPIRED;
				break;
				       
			default:
				errcode = ECONN_CONFCONN_REJECTED_AUTH_INVALID;
				break;					
			}

			if (errcode) {
				warning("sft: access denied for toolver: %s "
					"sft_url=%s sft_tuple=%s\n",
					toolver, sft_url, sft_tuple);
				err = reply_connerror(hc, cmsg, errcode);

				goto out;
			}
				
			/* If we have a TURN URL it means we are federated */
			turl = avs_service_turn_url();
			if (turl) {
				isfederated = true;
				str_ncpy(turn.url, turl, sizeof(turn.url));
				str_ncpy(turn.username,
					 sft->fed_turn.username,
					 sizeof(turn.username));
				str_ncpy(turn.credential,
					 sft->fed_turn.credential,
					 sizeof(turn.credential));
			}
			err = alloc_group(sft, &group, convid,
					  isfederated ? &turn : NULL);
			if (err)
				goto out;

			group_created = true;
		}

		if (avs_service_use_turn()) {
			turnv = cmsg->u.confconn.turnv;
			turnc = cmsg->u.confconn.turnc;
		}
		else {
			turnv = NULL;
			turnc = 0;
		}

		info("sft: using %d TURN servers for call\n", turnc);
		err = alloc_call(&call,
				 sft,
				 toolver,
				 turnv,
				 turnc,
				 group, userid, clientid,
				 callid, cmsg->sessid_sender,
				 cmsg->u.confconn.selective_audio,
				 cmsg->u.confconn.selective_video,
				 NUM_RTP_STREAMS,
				 cmsg->u.confconn.vstreams,
				 true);
		if (err)
			goto out;

		//call->join_ts = tmr_jiffies();

		if (cmsg->u.confconn.update) {
			call->update = true;
			if (!group->started)
				group->started = true;
		}		

		if (cmsg->u.confconn.sft_url &&
		    str_len(cmsg->u.confconn.sft_url) > 0) {
			str_dup(&call->sft_url,
				cmsg->u.confconn.sft_url);
		}
		if (cmsg->u.confconn.sft_tuple &&
		    str_len(cmsg->u.confconn.sft_tuple) > 0) {
			split_tuple(call, cmsg->u.confconn.sft_tuple);
			info("new_call: tuple: %J(cid=%u)\n", &call->sft_tuple, call->sft_cid);
			group->isfederated = true;
		}
		
		
		assign_task(call, new_call, hc, true);
	}
	
 out:
 bad_req:
	if (err && group_created)
		dict_remove(sft->groups, convid);

	mem_deref(call);
	mem_deref(group);
	mem_deref(cmsg);
	mem_deref(callid);
	mem_deref(url);
	mem_deref(params);

	if (err) {
		switch(err) {
		case ESHUTDOWN:
			http_ereply(hc, 303, "See other");
			break;

		default:
			http_ereply(hc, 400, "Bad request");
			break;
		}
	}
}

static void sft_destructor(void *arg)
{
	struct sft *sft = arg;

	lock_write_get(sft->lock);
	
	/* Calls first: call_destructor removes the call's group from
	 * sft->groups when the call was the group's last.
	 */
	dict_flush(sft->calls);
	mem_deref(sft->calls);
	dict_flush(sft->provisional.calls);
	mem_deref(sft->provisional.calls);
	dict_flush(sft->groups);
	mem_deref(sft->groups);
	list_flush(&sft->cbl);
	list_flush(&sft->ecalls);

	mem_deref(sft->httpd);
	mem_deref(sft->httpd_stats);
	mem_deref(sft->httpd_sft_req);
	mem_deref(sft->msys);

	lock_rel(sft->lock);

	mem_deref(sft->lock);
}

static void part_destructor(void *arg)
{
	struct participant *part = arg;

	list_unlink(&part->le);

	info("part_dtor(%p): call: %p[%u]\n", part, part->call, mem_nrefs(part->call));

	mem_deref(part->call);	

	list_flush(&part->authl);

	mem_deref(part->userid);
	mem_deref(part->clientid);
}

static int append_participant(struct group *group,
			      struct call *call, struct call *other)
{
	struct participant *part;

	part = mem_zalloc(sizeof(*part), part_destructor);
	if (!part)
		return ENOMEM;

	part->group = group;

	part->call = mem_ref(other);
	str_dup(&part->userid, other->userid);
	part->ssrca = other->audio.ssrc;
	part->ssrcv = other->video.ssrc;
	part->ix = group->part_ix;
	part->level = AUDIO_LEVEL_ABS_SILENCE;

	list_init(&part->authl);
	list_append(&call->partl, &part->le, part);

	return 0;
}

static struct participant *find_call_part(struct call *call,
					  struct call *other)
{
	struct participant *part = NULL;
	struct le *le;
	bool found = false;

	le = call->partl.head;
	while(le && !found) {
		part = le->data;
		found = part->call == other;
		le = le->next;
	}

	return (found) ? part : NULL;
}

static int append_group(struct group *group, struct call *call)
{
	struct le *le;

	info("call(%p): adding to group:%p index=%lu\n", call, group,
	     group->part_ix);

	LIST_FOREACH(&group->calll, le) {
		struct call *cg = le->data;

		if (call->issft) {
			struct participant *part;

			//if (cg->issft)
			//	continue;

			part = find_call_part(cg, call);
			if (!part)
				append_participant(group, cg, call);
			part = find_call_part(call, cg);
			if (!part)
				append_participant(group, call, cg);
		}
		else {
			/* Append the other participants to this call */
			append_participant(group, call, cg);
			/* Append this call to other participants */
			append_participant(group, cg, call);
		}
	}

	call->part_ix = group->part_ix;
	++group->part_ix;
	list_append(&group->calll, &call->group_le, call);

	return 0;
}

static void generate_client_blacklist(struct list *cbl, const char *blstr)
{
	char *blactual;
	char *blsep;
	char *vstr;
	int err;

	info("generate_client_blacklist: %s\n", blstr);
	err = str_dup(&blactual, blstr);
	if (err)
		return;

	blsep = blactual;
	while ((vstr = strsep(&blsep, ",")) != NULL) {
		struct ver_elem *vel;

		vel = mem_zalloc(sizeof(*vel), vel_destructor);
		while(isspace(*vstr)) {
			++vstr;
		}

		if (*vstr == '<') {
			vel->lessthan = true;
			++vstr;
		}
		ver2vel(vstr, vel);
		list_append(cbl, &vel->le, vel);
	}

	mem_deref(blactual);
}

static bool shutdown_handler(void *arg)
{
	struct sft *sft = arg;

	return sft->ecalls.head == NULL && sft->provisional.ecalls.head == NULL;
}

static int module_init(void)
{
	struct sft *sft;
	struct sa *laddr;
	struct mediapump *mp;
	const char *blacklist;
	const struct pl *secret;
	int err;
	
	info("sft: module loading...\n");

	sft = mem_zalloc(sizeof(*sft), sft_destructor);
	if (!sft)
		return ENOMEM;

	sft->seqno = 1;

	avs_service_register_shutdown_handler(shutdown_handler, sft);

	err = lock_alloc(&sft->lock);
	if (err) {
		error("sft: failed to allock lock: %m\n", err);
		goto out;
	}
	err = dict_alloc(&sft->calls);
	if (err) {
		error("sft: failed to alloc calls dict: %m\n", err);
		goto out;
	}
	err = dict_alloc(&sft->groups);
	if (err) {
		error("sft: failed to alloc groups dict: %m\n", err);
		goto out;
	}
	err = dict_alloc(&sft->provisional.calls);
	if (err) {
		error("sft: failed to alloc provisionals dict: %m\n", err);
		goto out;
	}
	list_init(&sft->provisional.ecalls);

	list_init(&sft->ecalls);
	sft->start_ts = tmr_jiffies();

	mp = mediapump_get("reflow");
	if (!mp) {
		err = ENOSYS;
		goto out;
	}
	err = mediapump_set_handlers(mp,
				     reflow_alloc_handler,
				     reflow_close_handler,
				     reflow_version_handler,
				     reflow_rtp_recv,
				     reflow_rtcp_recv,
				     reflow_dc_recv);
	if (err) {
		warning("sft: mediaflow_set_handlers: failed: %m\n", err);
		goto out;
	}

	laddr = avs_service_req_addr();

	err = httpd_alloc(&sft->httpd, laddr, http_req_handler, sft);
	if (err) {
		error("sft: could not alloc httpd: %m\n", err);
		goto out;
	}

	laddr = avs_service_media_addr();
	sa_cpy(&sft->mediasa, laddr);
	info("sft: using %j as media address\n", &sft->mediasa);

	laddr = avs_service_metrics_addr();
	err = httpd_alloc(&sft->httpd_stats, laddr, http_stats_handler, sft);
	if (err) {
		error("sft: could not alloc stats httpd: %m\n", err);
		goto out;
	}

	laddr = avs_service_sft_req_addr();
	if (sa_isset(laddr, SA_ADDR) && sa_isset(laddr, SA_PORT)) {
		info("sft: starting SFT-request server on: %J\n", laddr);
		err = httpd_alloc(&sft->httpd_sft_req, laddr, sft_req_handler, sft);
		if (err) {
			error("sft: could not alloc sft_req httpd: %m\n", err);
			goto out;
		}
	}

	strcpy(sft->uuid, "_");
	sft->url = avs_service_url();
	info("sft: using sft_url=%s\n", sft->url);

	/* Add any blacklisted clients */
	blacklist = avs_service_blacklist();
	if (blacklist)
		generate_client_blacklist(&sft->cbl, blacklist);

	err = msystem_get(&sft->msys, "audummy", NULL, NULL, sft);
	if (err) {
		error("sft: could not get msystem: %m\n", err);
		goto out;
	}
	msystem_set_project(SFT_PROJECT);
	msystem_set_version(SFT_VERSION);

	secret = avs_service_secret();
	if (secret) {
		size_t clen = sizeof(sft->fed_turn.credential) - 1;
		
		zrest_generate_sft_username(sft->fed_turn.username,
					    sizeof(sft->fed_turn.username));
		zrest_get_password(sft->fed_turn.credential,
				   &clen,
				   sft->fed_turn.username,
				   secret->p, secret->l);
		sft->fed_turn.credential[clen] = '\0';
	}

	info("sft: username: %s cred: %s\n", sft->fed_turn.username, sft->fed_turn.credential);
	
	worker_init();

 out:
	if (err)
		mem_deref(sft);
	else {
		g_sft = sft;
	}

	return err;
}


static int module_close(void)
{
	info("sft: module unloading...\n");

	/* Calls still in the dicts are destroyed by sft_destructor after
	 * the workers have stopped, see call_destructor.
	 */
	if (g_sft)
		g_sft->closing = true;

	worker_close();
	
	mem_deref(g_sft);

	return 0;
}
	

EXPORT_SYM const struct mod_export DECL_EXPORTS(sft) = {
	"sft",
	"application",
	module_init,
	module_close,
};


	
