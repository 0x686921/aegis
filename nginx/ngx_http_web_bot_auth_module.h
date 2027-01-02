#ifndef _NGX_HTTP_WEB_BOT_AUTH_MODULE_H_INCLUDED_
#define _NGX_HTTP_WEB_BOT_AUTH_MODULE_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


/* maxMessage in cmd/aegis-verifier/message.go */
#define NGX_HTTP_WBA_MAX_MESSAGE  (200 * 1024)

/* what a check has in front of the request head */
#define NGX_HTTP_WBA_CHECK_SIZE   18

/* The program's own defaults in milliseconds. A test compares them. */
#define NGX_HTTP_WBA_DEFAULT_FETCH_TIMEOUT  5000
#define NGX_HTTP_WBA_DEFAULT_MIN_TTL        60000
#define NGX_HTTP_WBA_DEFAULT_MAX_TTL        86400000


/* from the weakest to the strictest, which comparisons rely on */
enum {
    NGX_HTTP_WBA_OFF = 0,
    NGX_HTTP_WBA_OBSERVE,
    NGX_HTTP_WBA_ENFORCE,
    NGX_HTTP_WBA_REQUIRE
};


/*
 * The indexes of ngx_http_wba_outcomes. Memory that is set to zeros must never
 * say verified.
 */
enum {
    NGX_HTTP_WBA_UNVERIFIED = 0,
    NGX_HTTP_WBA_INVALID,
    NGX_HTTP_WBA_VERIFIED,
    NGX_HTTP_WBA_OUTCOMES
};


/* a setting of the program as the operator wrote it */

typedef struct {
    int64_t                  number;           /* a time is in nanoseconds */
    ngx_array_t             *list;             /* of ngx_str_t */
    u_char                  *file;             /* NULL when not set */
    ngx_uint_t               line;             /* not set for a list */
} ngx_http_wba_setting_t;


typedef struct {
    ngx_str_t                hello;            /* the whole hello as JSON,
                                                  empty when no site uses
                                                  the module */
    ngx_http_handler_pt      rewrite;          /* nginx's own, at REWRITE */
} ngx_http_wba_main_conf_t;


typedef struct {
    ngx_str_t                identity_header;  /* empty when not set */
    ngx_array_t             *trusted_proxy;    /* of ngx_cidr_t, or NULL */

    /* set only when the mode of the server block is not off */
    ngx_array_t             *names;            /* of ngx_http_server_name_t */
    uint32_t                 site;             /* index in the hello */
    ngx_msec_t               wait;             /* the longest for an answer */

    ngx_http_wba_setting_t   allowed_hosts;
    ngx_http_wba_setting_t   fetch_timeout;
    ngx_http_wba_setting_t   max_directory_size;
    ngx_http_wba_setting_t   ttl;
    ngx_http_wba_setting_t   min_ttl;
    ngx_http_wba_setting_t   max_ttl;
    ngx_http_wba_setting_t   negative_ttl;
    ngx_http_wba_setting_t   max_cache_entries;
    ngx_http_wba_setting_t   max_concurrent_fetches;
    ngx_http_wba_setting_t   max_validity;
    ngx_http_wba_setting_t   clock_skew;
    ngx_http_wba_setting_t   max_signatures;
    ngx_http_wba_setting_t   algorithms;
    ngx_http_wba_setting_t   max_nonces;
} ngx_http_wba_srv_conf_t;


typedef struct {
    ngx_uint_t               mode;
    ngx_uint_t               site_mode;        /* of the server block around */

    /* where web_bot_auth stands, when it is set on this level */
    u_char                  *file;
    ngx_uint_t               line;
} ngx_http_wba_loc_conf_t;


typedef struct {
    ngx_uint_t               outcome;
    ngx_str_t                reason;           /* empty when verified */

    /* empty when not verified */
    ngx_str_t                agent;
    ngx_str_t                keyid;
    ngx_str_t                label;

    /* the status of a block, 0 lets the request through */
    ngx_uint_t               enforce;
    ngx_uint_t               require;
} ngx_http_wba_answer_t;


typedef struct ngx_http_wba_message_s  ngx_http_wba_message_t;
typedef struct ngx_http_wba_check_s    ngx_http_wba_check_t;

/*
 * One question to the program about a request. The caller sets it to zeros, and
 * then pool, done and data. It must call ngx_http_wba_link_cancel() before the
 * memory of the check goes away.
 */

struct ngx_http_wba_check_s {
    ngx_rbtree_node_t        node;
    uint64_t                 id;               /* 0 when nothing waits */
    ngx_http_wba_message_t  *message;          /* NULL once it is sent */
    ngx_pool_t              *pool;             /* for the answer's text */
    ngx_event_t              timer;
    ngx_http_wba_answer_t    answer;
    void                   (*done)(ngx_http_wba_check_t *check);
    void                    *data;
};


/* what the module keeps about a client's request until its end */

typedef struct {
    ngx_http_wba_check_t     check;            /* with the answer */
    unsigned                 done:1;           /* the answer is final */
} ngx_http_wba_ctx_t;


void *ngx_http_wba_create_main_conf(ngx_conf_t *cf);
void *ngx_http_wba_create_srv_conf(ngx_conf_t *cf);
char *ngx_http_wba_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child);
void *ngx_http_wba_create_loc_conf(ngx_conf_t *cf);
char *ngx_http_wba_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child);
ngx_int_t ngx_http_wba_init_sites(ngx_conf_t *cf);
ngx_uint_t ngx_http_wba_equal(ngx_str_t *a, ngx_str_t *b);

/* whether a CGI application can take one header for the other */
ngx_uint_t ngx_http_wba_same_name(ngx_str_t *a, ngx_str_t *b);

ngx_int_t ngx_http_wba_program_init(ngx_cycle_t *cycle);
void ngx_http_wba_program_read_log(ngx_cycle_t *cycle);
void ngx_http_wba_close(ngx_socket_t *s);

ngx_int_t ngx_http_wba_link_init(ngx_cycle_t *cycle);

/*
 * The head and the number of its lines come from ngx_http_wba_head(). After
 * NGX_AGAIN the check waits, and done is called later, never before this
 * returns. After NGX_DECLINED it does not wait. The answer is always set, and
 * it is unverified until another one comes.
 */
ngx_int_t ngx_http_wba_link_ask(ngx_http_wba_check_t *check,
    ngx_http_wba_srv_conf_t *wscf, ngx_uint_t https, uint32_t lines,
    ngx_str_t *head);

/* It is safe to call always, and done is not called after it. */
void ngx_http_wba_link_cancel(ngx_http_wba_check_t *check);

/* It is safe for a request that nginx has not read to its end. */
ngx_uint_t ngx_http_wba_signed(ngx_http_request_t *r);

ngx_uint_t ngx_http_wba_two_hosts(ngx_http_request_t *r);
ngx_uint_t ngx_http_wba_own_host(ngx_http_request_t *r, ngx_array_t *names);
ngx_uint_t ngx_http_wba_https(ngx_http_request_t *r,
    ngx_array_t *trusted_proxy);

/* NGX_DECLINED when the message with this head would be over the limit */
ngx_int_t ngx_http_wba_head(ngx_http_request_t *r, ngx_str_t *head,
    uint32_t *lines);

/*
 * Removes every spelling of the header from the request. It is safe for a
 * request that nginx has not read to its end. An empty name fits no header,
 * because nginx refuses one without a name. Subrequests share the list, so this
 * must have run before the first of them.
 */
void ngx_http_wba_strip(ngx_http_request_t *r, ngx_str_t *name);

/* After NGX_ERROR the request has no such header. */
ngx_int_t ngx_http_wba_set_identity(ngx_http_request_t *r, ngx_str_t *name,
    ngx_str_t *agent);

/* the answer for a request that the program did not check */
void ngx_http_wba_unverified(ngx_http_wba_answer_t *answer, char *reason);

/*
 * It works after an internal redirect and for a subrequest too. It returns NULL
 * on a site that is off, and when nginx rejected the request before the check.
 * Without done there is no answer, as when the client left while the request
 * waited.
 */
ngx_http_wba_ctx_t *ngx_http_wba_find_ctx(ngx_http_request_t *r);


extern ngx_module_t   ngx_http_web_bot_auth_module;
extern ngx_command_t  ngx_http_wba_commands[];
extern ngx_str_t      ngx_http_wba_outcomes[];

/*
 * nginx's end of the control socket. It is NGX_INVALID_FILE while no cycle uses
 * the module and when nginx could not make a process for the program. When that
 * process could not run the program or has ended, the other end is closed.
 */
extern ngx_socket_t   ngx_http_wba_control;


#endif /* _NGX_HTTP_WEB_BOT_AUTH_MODULE_H_INCLUDED_ */
