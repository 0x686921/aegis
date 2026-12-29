#ifndef _NGX_HTTP_WEB_BOT_AUTH_MODULE_H_INCLUDED_
#define _NGX_HTTP_WEB_BOT_AUTH_MODULE_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


/* maxMessage in cmd/aegis-verifier/message.go */
#define NGX_HTTP_WBA_MAX_MESSAGE  (200 * 1024)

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


void *ngx_http_wba_create_main_conf(ngx_conf_t *cf);
void *ngx_http_wba_create_srv_conf(ngx_conf_t *cf);
char *ngx_http_wba_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child);
void *ngx_http_wba_create_loc_conf(ngx_conf_t *cf);
char *ngx_http_wba_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child);
ngx_int_t ngx_http_wba_init_sites(ngx_conf_t *cf);

ngx_int_t ngx_http_wba_program_init(ngx_cycle_t *cycle);
void ngx_http_wba_program_read_log(ngx_cycle_t *cycle);


extern ngx_module_t   ngx_http_web_bot_auth_module;
extern ngx_command_t  ngx_http_wba_commands[];

/*
 * nginx's end of the control socket. It is NGX_INVALID_FILE while no cycle uses
 * the module and when nginx could not make a process for the program. When that
 * process could not run the program or has ended, the other end is closed.
 */
extern ngx_socket_t   ngx_http_wba_control;


#endif /* _NGX_HTTP_WEB_BOT_AUTH_MODULE_H_INCLUDED_ */
