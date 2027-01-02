/*
 * This is only for the tests and not part of any package. It stands for a
 * module of somebody else that works on the same requests.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


static ngx_int_t ngx_http_wba_neighbor_init(ngx_conf_t *cf);
static ngx_int_t ngx_http_wba_neighbor_read_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_wba_neighbor_server_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_wba_neighbor_add_handler(ngx_http_request_t *r);


static ngx_http_module_t  ngx_http_wba_neighbor_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_http_wba_neighbor_init,            /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    NULL,                                  /* create location configuration */
    NULL                                   /* merge location configuration */
};


ngx_module_t  ngx_http_wba_neighbor_module = {
    NGX_MODULE_V1,
    &ngx_http_wba_neighbor_module_ctx,     /* module context */
    NULL,                                  /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_str_t  ngx_http_wba_neighbor_names[] = {
    ngx_string("web_bot_auth_outcome"),
    ngx_string("web_bot_auth_signed"),
    ngx_string("web_bot_auth_reason"),
    ngx_string("web_bot_auth_agent"),
    ngx_string("web_bot_auth_keyid"),
    ngx_string("web_bot_auth_label")
};

#define NGX_HTTP_WBA_NEIGHBOR_VARIABLES                                       \
    (sizeof(ngx_http_wba_neighbor_names) / sizeof(ngx_str_t))

static ngx_int_t  ngx_http_wba_neighbor_indexes[NGX_HTTP_WBA_NEIGHBOR_VARIABLES];


static ngx_int_t
ngx_http_wba_neighbor_init(ngx_conf_t *cf)
{
    ngx_uint_t                  i;
    ngx_http_handler_pt        *h;
    ngx_http_core_main_conf_t  *cmcf;

    for (i = 0; i < NGX_HTTP_WBA_NEIGHBOR_VARIABLES; i++) {
        ngx_http_wba_neighbor_indexes[i] =
            ngx_http_get_variable_index(cf, &ngx_http_wba_neighbor_names[i]);

        if (ngx_http_wba_neighbor_indexes[i] == NGX_ERROR) {
            return NGX_ERROR;
        }
    }

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    /* The handler of the module that is loaded last is the first to run. */

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_POST_READ_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_wba_neighbor_read_handler;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_SERVER_REWRITE_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_wba_neighbor_server_handler;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PREACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_wba_neighbor_add_handler;

    return NGX_OK;
}


static ngx_int_t
ngx_http_wba_neighbor_read_handler(ngx_http_request_t *r)
{
    ngx_uint_t  i;

    for (i = 0; i < NGX_HTTP_WBA_NEIGHBOR_VARIABLES; i++) {
        if (ngx_http_get_indexed_variable(r, ngx_http_wba_neighbor_indexes[i])
            == NULL)
        {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
    }

    return NGX_DECLINED;
}


/* It answers the requests for one path itself. */

static ngx_int_t
ngx_http_wba_neighbor_server_handler(ngx_http_request_t *r)
{
    static ngx_str_t  path = ngx_string("/neighbor");

    if (r->uri.len == path.len
        && ngx_memcmp(r->uri.data, path.data, path.len) == 0)
    {
        return NGX_HTTP_NO_CONTENT;
    }

    return NGX_DECLINED;
}


/*
 * The header has the outcome that the other handler got, because this call
 * returns a value that nginx already has.
 */

static ngx_int_t
ngx_http_wba_neighbor_add_handler(ngx_http_request_t *r)
{
    ngx_table_elt_t            *h;
    ngx_http_variable_value_t  *outcome;

    outcome = ngx_http_get_indexed_variable(r,
                                            ngx_http_wba_neighbor_indexes[0]);

    h = ngx_list_push(&r->headers_in.headers);

    if (outcome == NULL || h == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    h->hash = 1;
    h->next = NULL;
    ngx_str_set(&h->key, "X-Neighbor");
    h->value.len = outcome->len;
    h->value.data = outcome->data;
    h->lowcase_key = (u_char *) "x-neighbor";

    return NGX_DECLINED;
}
