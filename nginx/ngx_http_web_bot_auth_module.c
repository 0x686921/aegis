#include "ngx_http_web_bot_auth_module.h"


static ngx_int_t ngx_http_wba_add_variables(ngx_conf_t *cf);
static ngx_int_t ngx_http_wba_init(ngx_conf_t *cf);
static ngx_int_t ngx_http_wba_init_process(ngx_cycle_t *cycle);
static ngx_int_t ngx_http_wba_post_read_handler(ngx_http_request_t *r);
static ngx_uint_t ngx_http_wba_signed(ngx_http_request_t *r);
static void ngx_http_wba_done(ngx_http_wba_check_t *check);
static void ngx_http_wba_cleanup(void *data);
static ngx_int_t ngx_http_wba_outcome_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_wba_text_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);


static ngx_http_module_t  ngx_http_wba_module_ctx = {
    ngx_http_wba_add_variables,            /* preconfiguration */
    ngx_http_wba_init,                     /* postconfiguration */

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


static ngx_http_variable_t  ngx_http_wba_variables[] = {

    { ngx_string("web_bot_auth_outcome"), NULL,
      ngx_http_wba_outcome_variable, 0, 0, 0 },

    { ngx_string("web_bot_auth_reason"), NULL, ngx_http_wba_text_variable,
      offsetof(ngx_http_wba_answer_t, reason), 0, 0 },

    { ngx_string("web_bot_auth_agent"), NULL, ngx_http_wba_text_variable,
      offsetof(ngx_http_wba_answer_t, agent), 0, 0 },

      ngx_http_null_variable
};


/* the words of the program, by the values of the outcomes */
ngx_str_t  ngx_http_wba_outcomes[] = {
    ngx_string("unverified"),
    ngx_string("invalid"),
    ngx_string("verified")
};


static ngx_int_t
ngx_http_wba_add_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t  *var, *v;

    for (v = ngx_http_wba_variables; v->name.len; v++) {
        var = ngx_http_add_variable(cf, &v->name, v->flags);
        if (var == NULL) {
            return NGX_ERROR;
        }

        var->get_handler = v->get_handler;
        var->data = v->data;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_wba_init(ngx_conf_t *cf)
{
    ngx_http_handler_pt        *h;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_POST_READ_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_wba_post_read_handler;

    return ngx_http_wba_init_sites(cf);
}


static ngx_int_t
ngx_http_wba_init_process(ngx_cycle_t *cycle)
{
    ngx_http_wba_program_read_log(cycle);

    return ngx_http_wba_link_init(cycle);
}


static ngx_int_t
ngx_http_wba_post_read_handler(ngx_http_request_t *r)
{
    uint32_t                  lines;
    ngx_int_t                 rc;
    ngx_str_t                 head;
    ngx_uint_t                https;
    ngx_event_t              *rev;
    ngx_pool_cleanup_t       *cln;
    ngx_http_wba_check_t     *check;
    ngx_http_wba_loc_conf_t  *wlcf;
    ngx_http_wba_srv_conf_t  *wscf;

    wlcf = ngx_http_get_module_loc_conf(r, ngx_http_web_bot_auth_module);

    if (wlcf->mode == NGX_HTTP_WBA_OFF) {
        return NGX_DECLINED;
    }

    /* ngx_http_wba_done() runs the phase again when the answer is there. */

    if (ngx_http_get_module_ctx(r, ngx_http_web_bot_auth_module)) {
        return NGX_DECLINED;
    }

    if (!ngx_http_wba_signed(r)) {
        return NGX_DECLINED;
    }

    cln = ngx_pool_cleanup_add(r->pool, sizeof(ngx_http_wba_check_t));
    if (cln == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    check = cln->data;
    ngx_memzero(check, sizeof(ngx_http_wba_check_t));

    check->pool = r->pool;
    check->done = ngx_http_wba_done;
    check->data = r;

    cln->handler = ngx_http_wba_cleanup;

    ngx_http_set_ctx(r, check, ngx_http_web_bot_auth_module);

    rc = ngx_http_wba_head(r, &head, &lines);

    if (rc == NGX_ERROR) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (rc == NGX_DECLINED) {
        ngx_http_wba_unverified(&check->answer, "other");
        return NGX_DECLINED;
    }

    https = 0;

#if (NGX_HTTP_SSL)
    if (r->connection->ssl) {
        https = 1;
    }
#endif

    wscf = ngx_http_get_module_srv_conf(r, ngx_http_web_bot_auth_module);

    if (ngx_http_wba_link_ask(check, wscf, https, lines, &head)
        == NGX_DECLINED)
    {
        return NGX_DECLINED;
    }

    /* Until the answer comes, only the end of the client matters. */

    rev = r->connection->read;

    if (rev->ready) {
        ngx_post_event(rev, &ngx_posted_events);

    } else if (ngx_handle_read_event(rev, 0) != NGX_OK) {
        ngx_http_wba_link_cancel(check);
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    r->read_event_handler = ngx_http_test_reading;
    r->write_event_handler = ngx_http_request_empty_handler;

    return NGX_AGAIN;
}


static ngx_uint_t
ngx_http_wba_signed(ngx_http_request_t *r)
{
    ngx_uint_t        i;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *header;

    part = &r->headers_in.headers.part;
    header = part->elts;

    for (i = 0; /* void */ ; i++) {

        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }

            part = part->next;
            header = part->elts;
            i = 0;
        }

        if (header[i].key.len == sizeof("signature") - 1
            && ngx_strncmp(header[i].lowcase_key, "signature",
                           sizeof("signature") - 1)
               == 0)
        {
            return 1;
        }
    }

    return 0;
}


static void
ngx_http_wba_done(ngx_http_wba_check_t *check)
{
    ngx_connection_t    *c;
    ngx_http_request_t  *r;

    r = check->data;
    c = r->connection;

    /*
     * When the client leaves, post_action can send the request to another
     * location. It then no longer waits, and nginx has cleared its context.
     */

    if (ngx_http_get_module_ctx(r, ngx_http_web_bot_auth_module) != check) {
        return;
    }

    ngx_http_set_log_request(c->log, r);

    r->read_event_handler = ngx_http_block_reading;
    r->write_event_handler = ngx_http_core_run_phases;

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);

    } else {
        ngx_http_core_run_phases(r);
    }

    ngx_http_run_posted_requests(c);
}


static void
ngx_http_wba_cleanup(void *data)
{
    ngx_http_wba_link_cancel(data);
}


void
ngx_http_wba_unverified(ngx_http_wba_answer_t *answer, char *reason)
{
    ngx_memzero(answer, sizeof(ngx_http_wba_answer_t));

    answer->outcome = NGX_HTTP_WBA_UNVERIFIED;
    answer->reason.data = (u_char *) reason;
    answer->reason.len = ngx_strlen(reason);
    answer->require = NGX_HTTP_FORBIDDEN;
}


static ngx_int_t
ngx_http_wba_outcome_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t             *outcome;
    ngx_http_wba_check_t  *check;

    check = ngx_http_get_module_ctx(r, ngx_http_web_bot_auth_module);

    if (check == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    outcome = &ngx_http_wba_outcomes[check->answer.outcome];

    v->len = outcome->len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    v->data = outcome->data;

    return NGX_OK;
}


static ngx_int_t
ngx_http_wba_text_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t             *text;
    ngx_http_wba_check_t  *check;

    check = ngx_http_get_module_ctx(r, ngx_http_web_bot_auth_module);

    if (check == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    text = (ngx_str_t *) ((char *) &check->answer + data);

    v->len = text->len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    v->data = text->data;

    return NGX_OK;
}
