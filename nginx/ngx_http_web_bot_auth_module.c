#include "ngx_http_web_bot_auth_module.h"


static ngx_int_t ngx_http_wba_init_process(ngx_cycle_t *cycle);


static ngx_http_module_t  ngx_http_wba_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_http_wba_init_sites,               /* postconfiguration */

    ngx_http_wba_create_main_conf,         /* create main configuration */
    NULL,                                  /* init main configuration */

    ngx_http_wba_create_srv_conf,          /* create server configuration */
    ngx_http_wba_merge_srv_conf,           /* merge server configuration */

    ngx_http_wba_create_loc_conf,          /* create location configuration */
    ngx_http_wba_merge_loc_conf            /* merge location configuration */
};


ngx_module_t  ngx_http_web_bot_auth_module = {
    NGX_MODULE_V1,
    &ngx_http_wba_module_ctx,              /* module context */
    ngx_http_wba_commands,                 /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    ngx_http_wba_program_init,             /* init module */
    ngx_http_wba_init_process,             /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_int_t
ngx_http_wba_init_process(ngx_cycle_t *cycle)
{
    ngx_http_wba_program_read_log(cycle);

    return NGX_OK;
}
