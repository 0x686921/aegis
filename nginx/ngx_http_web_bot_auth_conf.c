#include "ngx_http_web_bot_auth_module.h"


#define NGX_HTTP_WBA_NSEC_PER_MSEC  1000000

#define NGX_HTTP_WBA_HELLO_START                                              \
    "{\"version\":\"" NGX_HTTP_WBA_VERSION "\",\"sites\":["
#define NGX_HTTP_WBA_HELLO_END  "]}"


typedef struct {
    /* returns 0 or less for a value that is not allowed */
    int64_t                (*parse)(ngx_str_t *value);
    char                    *allowed;
} ngx_http_wba_unit_t;


static char *ngx_http_wba_set_mode(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_wba_set_identity_header(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_wba_set_trusted_proxy(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_wba_set_number(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_wba_set_list(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_wba_invalid(ngx_conf_t *cf, ngx_str_t *value,
    char *allowed);
static int64_t ngx_http_wba_parse_time(ngx_str_t *value);
static int64_t ngx_http_wba_parse_size(ngx_str_t *value);
static int64_t ngx_http_wba_parse_count(ngx_str_t *value);
static u_char ngx_http_wba_cgi_char(u_char c);
static ngx_http_wba_setting_t *ngx_http_wba_setting(ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_http_wba_check_ttls(ngx_conf_t *cf,
    ngx_http_wba_srv_conf_t *wscf);
static ngx_int_t ngx_http_wba_copy_names(ngx_conf_t *cf,
    ngx_http_wba_srv_conf_t *wscf, ngx_http_core_srv_conf_t *cscf);
static ngx_int_t ngx_http_wba_site_json(ngx_conf_t *cf,
    ngx_http_wba_srv_conf_t *wscf, ngx_str_t *json);
static ngx_int_t ngx_http_wba_check_program(ngx_conf_t *cf);


/* by the values of the modes */
static ngx_str_t  ngx_http_wba_modes[] = {
    ngx_string("off"),
    ngx_string("observe"),
    ngx_string("enforce"),
    ngx_string("require")
};


/*
 * The list of Algorithms in internal/check/settings.go. The message in
 * ngx_http_wba_set_list names the same ones.
 */

static ngx_str_t  ngx_http_wba_algorithms[] = {
    ngx_string("ml-dsa-44"),
    ngx_string("ed25519"),
    ngx_string("rsa-pss-sha512"),
    ngx_string("ecdsa-p256-sha256"),
    ngx_string("ecdsa-p384-sha384"),
    ngx_null_string
};


/* what Aegis reads beside the headers in nginx's own table */
static ngx_str_t  ngx_http_wba_reserved_headers[] = {
    ngx_string("Signature"),
    ngx_string("Signature-Input"),
    ngx_string("Signature-Agent"),
    ngx_string("X-Forwarded-Proto"),
    ngx_null_string
};


static ngx_http_wba_unit_t  ngx_http_wba_time = {
    ngx_http_wba_parse_time,
    "a time from 1ms to 9223372036854ms, such as \"30s\""
};


static ngx_http_wba_unit_t  ngx_http_wba_size = {
    ngx_http_wba_parse_size,
    "a size from 1 to 9223372036854775807 bytes, such as \"64k\""
};


static ngx_http_wba_unit_t  ngx_http_wba_count = {
    ngx_http_wba_parse_count,
    "a number from 1 to 9223372036854775807"
};


/*
 * What follows web_bot_auth_ in the name of a directive that sets a number or
 * a list is also the name of the setting in the hello.
 */

ngx_command_t  ngx_http_wba_commands[] = {

    { ngx_string("web_bot_auth"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_wba_set_mode,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("web_bot_auth_identity_header"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_wba_set_identity_header,
      NGX_HTTP_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("web_bot_auth_trusted_proxy"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_wba_set_trusted_proxy,
      NGX_HTTP_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("web_bot_auth_allowed_hosts"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_wba_set_list,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_wba_srv_conf_t, allowed_hosts),
      NULL },

    { ngx_string("web_bot_auth_fetch_timeout"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_wba_set_number,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_wba_srv_conf_t, fetch_timeout),
      &ngx_http_wba_time },

    { ngx_string("web_bot_auth_max_directory_size"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_wba_set_number,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_wba_srv_conf_t, max_directory_size),
      &ngx_http_wba_size },

    { ngx_string("web_bot_auth_ttl"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_wba_set_number,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_wba_srv_conf_t, ttl),
      &ngx_http_wba_time },

    { ngx_string("web_bot_auth_min_ttl"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_wba_set_number,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_wba_srv_conf_t, min_ttl),
      &ngx_http_wba_time },

    { ngx_string("web_bot_auth_max_ttl"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_wba_set_number,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_wba_srv_conf_t, max_ttl),
      &ngx_http_wba_time },

    { ngx_string("web_bot_auth_negative_ttl"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_wba_set_number,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_wba_srv_conf_t, negative_ttl),
      &ngx_http_wba_time },

    { ngx_string("web_bot_auth_max_cache_entries"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_wba_set_number,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_wba_srv_conf_t, max_cache_entries),
      &ngx_http_wba_count },

    { ngx_string("web_bot_auth_max_concurrent_fetches"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_wba_set_number,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_wba_srv_conf_t, max_concurrent_fetches),
      &ngx_http_wba_count },

    { ngx_string("web_bot_auth_max_validity"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_wba_set_number,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_wba_srv_conf_t, max_validity),
      &ngx_http_wba_time },

    { ngx_string("web_bot_auth_clock_skew"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_wba_set_number,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_wba_srv_conf_t, clock_skew),
      &ngx_http_wba_time },

    { ngx_string("web_bot_auth_max_signatures"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_wba_set_number,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_wba_srv_conf_t, max_signatures),
      &ngx_http_wba_count },

    { ngx_string("web_bot_auth_algorithms"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_1MORE,
      ngx_http_wba_set_list,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_wba_srv_conf_t, algorithms),
      ngx_http_wba_algorithms },

    { ngx_string("web_bot_auth_max_nonces"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1,
      ngx_http_wba_set_number,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_wba_srv_conf_t, max_nonces),
      &ngx_http_wba_count },

      ngx_null_command
};


static char *
ngx_http_wba_set_mode(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_wba_loc_conf_t  *wlcf = conf;

    ngx_str_t   *value;
    ngx_uint_t   mode;

    if (wlcf->mode != NGX_CONF_UNSET_UINT) {
        return "is duplicate";
    }

    value = cf->args->elts;

    for (mode = NGX_HTTP_WBA_OFF; mode <= NGX_HTTP_WBA_REQUIRE; mode++) {
        if (ngx_http_wba_equal(&value[1], &ngx_http_wba_modes[mode])) {
            wlcf->mode = mode;
            wlcf->file = cf->conf_file->file.name.data;
            wlcf->line = cf->conf_file->line;

            return NGX_CONF_OK;
        }
    }

    return ngx_http_wba_invalid(cf, &value[1],
                                "\"off\", \"observe\", \"enforce\" or "
                                "\"require\"");
}


static char *
ngx_http_wba_set_identity_header(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_wba_srv_conf_t  *wscf = conf;

    u_char              c;
    ngx_str_t          *value, *name, *reserved;
    ngx_uint_t          i;
    ngx_http_header_t  *header;

    static u_char  marks[] = "!#$%&'*+-.^_`|~";

    if (wscf->identity_header.data) {
        return "is duplicate";
    }

    value = cf->args->elts;
    name = &value[1];

    for (i = 0; i < name->len; i++) {
        c = name->data[i];

        if ((c < 'A' || c > 'Z') && (c < 'a' || c > 'z')
            && (c < '0' || c > '9')
            && ngx_strlchr(marks, marks + sizeof(marks) - 1, c) == NULL)
        {
            break;
        }
    }

    if (name->len == 0 || i < name->len) {
        return ngx_http_wba_invalid(cf, name, "a header name such as "
                                              "\"Web-Bot-Auth-Agent\"");
    }

    reserved = NULL;

    for (header = ngx_http_headers_in; header->name.len; header++) {
        if (ngx_http_wba_same_name(name, &header->name)) {
            reserved = &header->name;
        }
    }

    for (i = 0; ngx_http_wba_reserved_headers[i].len; i++) {
        if (ngx_http_wba_same_name(name, &ngx_http_wba_reserved_headers[i])) {
            reserved = &ngx_http_wba_reserved_headers[i];
        }
    }

    if (reserved) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%V\" cannot be \"%V\", nginx or Aegis reads "
                           "the header \"%V\" itself",
                           &cmd->name, name, reserved);
        return NGX_CONF_ERROR;
    }

    wscf->identity_header = *name;

    return NGX_CONF_OK;
}


static char *
ngx_http_wba_set_trusted_proxy(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_wba_srv_conf_t  *wscf = conf;

    ngx_int_t    rc;
    ngx_str_t   *value;
    ngx_uint_t   i;
    ngx_cidr_t  *cidr;

    if (wscf->trusted_proxy == NULL) {
        wscf->trusted_proxy = ngx_array_create(cf->pool, 2, sizeof(ngx_cidr_t));
        if (wscf->trusted_proxy == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    value = cf->args->elts;

    for (i = 1; i < cf->args->nelts; i++) {

        cidr = ngx_array_push(wscf->trusted_proxy);
        if (cidr == NULL) {
            return NGX_CONF_ERROR;
        }

        ngx_memzero(cidr, sizeof(ngx_cidr_t));

        if (ngx_strcmp(value[i].data, "unix:") == 0) {
            cidr->family = AF_UNIX;
            continue;
        }

        rc = ngx_ptocidr(&value[i], cidr);

        if (rc == NGX_ERROR) {
            return ngx_http_wba_invalid(cf, &value[i],
                                        "an IP address, a network such as "
                                        "\"10.0.0.0/8\", or \"unix:\"");
        }

        if (rc == NGX_DONE) {
            ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                               "low address bits of %V are meaningless",
                               &value[i]);
        }
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_wba_set_number(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_str_t               *value;
    ngx_http_wba_unit_t     *unit;
    ngx_http_wba_setting_t  *setting;

    setting = ngx_http_wba_setting(cmd, conf);

    if (setting->file) {
        return "is duplicate";
    }

    value = cf->args->elts;
    unit = cmd->post;

    setting->number = unit->parse(&value[1]);
    if (setting->number <= 0) {
        return ngx_http_wba_invalid(cf, &value[1], unit->allowed);
    }

    setting->file = cf->conf_file->file.name.data;
    setting->line = cf->conf_file->line;

    return NGX_CONF_OK;
}


static char *
ngx_http_wba_set_list(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_str_t               *value, *known, *item;
    ngx_uint_t               i, n;
    ngx_http_wba_setting_t  *setting;

    setting = ngx_http_wba_setting(cmd, conf);

    if (setting->list == NULL) {
        setting->list = ngx_array_create(cf->pool, 4, sizeof(ngx_str_t));
        if (setting->list == NULL) {
            return NGX_CONF_ERROR;
        }

        setting->file = cf->conf_file->file.name.data;
    }

    value = cf->args->elts;
    known = cmd->post;

    for (i = 1; i < cf->args->nelts; i++) {

        if (known) {
            for (n = 0; known[n].len; n++) {
                if (ngx_http_wba_equal(&value[i], &known[n])) {
                    break;
                }
            }

            if (known[n].len == 0) {
                return ngx_http_wba_invalid(cf, &value[i],
                                            "among ml-dsa-44, ed25519, "
                                            "rsa-pss-sha512, ecdsa-p256-sha256 "
                                            "and ecdsa-p384-sha384");
            }

            item = setting->list->elts;

            for (n = 0; n < setting->list->nelts; n++) {
                if (ngx_http_wba_equal(&value[i], &item[n])) {
                    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                       "\"%V\" directive names \"%V\" twice",
                                       &cmd->name, &value[i]);
                    return NGX_CONF_ERROR;
                }
            }
        }

        item = ngx_array_push(setting->list);
        if (item == NULL) {
            return NGX_CONF_ERROR;
        }

        *item = value[i];
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_wba_invalid(ngx_conf_t *cf, ngx_str_t *value, char *allowed)
{
    ngx_str_t  *args;

    args = cf->args->elts;

    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "invalid value \"%V\" in \"%V\" directive, "
                       "it must be %s",
                       value, &args[0], allowed);

    return NGX_CONF_ERROR;
}


static int64_t
ngx_http_wba_parse_time(ngx_str_t *value)
{
    int64_t  msec;

    msec = ngx_parse_time(value, 0);

    if (msec > INT64_MAX / NGX_HTTP_WBA_NSEC_PER_MSEC) {
        return NGX_ERROR;
    }

    return msec * NGX_HTTP_WBA_NSEC_PER_MSEC;
}


static int64_t
ngx_http_wba_parse_size(ngx_str_t *value)
{
    return ngx_parse_size(value);
}


static int64_t
ngx_http_wba_parse_count(ngx_str_t *value)
{
    return ngx_atoi(value->data, value->len);
}


ngx_uint_t
ngx_http_wba_equal(ngx_str_t *a, ngx_str_t *b)
{
    return a->len == b->len && ngx_memcmp(a->data, b->data, a->len) == 0;
}


/*
 * CGI applications can get headers whose names differ only in case or in their
 * punctuation under one name. cgiName in aegis.go does the same.
 */

ngx_uint_t
ngx_http_wba_same_name(ngx_str_t *a, ngx_str_t *b)
{
    size_t  i;

    if (a->len != b->len) {
        return 0;
    }

    for (i = 0; i < a->len; i++) {
        if (ngx_http_wba_cgi_char(a->data[i])
            != ngx_http_wba_cgi_char(b->data[i]))
        {
            return 0;
        }
    }

    return 1;
}


static u_char
ngx_http_wba_cgi_char(u_char c)
{
    c = ngx_toupper(c);

    if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
        return c;
    }

    return '_';
}


/* returns NULL when the directive is not for a setting of the program */

static ngx_http_wba_setting_t *
ngx_http_wba_setting(ngx_command_t *cmd, void *conf)
{
    if (cmd->set != ngx_http_wba_set_number
        && cmd->set != ngx_http_wba_set_list)
    {
        return NULL;
    }

    return (ngx_http_wba_setting_t *) ((char *) conf + cmd->offset);
}


void *
ngx_http_wba_create_main_conf(ngx_conf_t *cf)
{
    return ngx_pcalloc(cf->pool, sizeof(ngx_http_wba_main_conf_t));
}


void *
ngx_http_wba_create_srv_conf(ngx_conf_t *cf)
{
    return ngx_pcalloc(cf->pool, sizeof(ngx_http_wba_srv_conf_t));
}


char *
ngx_http_wba_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_wba_srv_conf_t *prev = parent;
    ngx_http_wba_srv_conf_t *conf = child;

    ngx_command_t           *cmd;
    ngx_http_wba_setting_t  *setting;

    if (conf->identity_header.data == NULL) {
        conf->identity_header = prev->identity_header;
    }

    if (conf->trusted_proxy == NULL) {
        conf->trusted_proxy = prev->trusted_proxy;
    }

    for (cmd = ngx_http_wba_commands; cmd->name.len; cmd++) {
        setting = ngx_http_wba_setting(cmd, conf);

        if (setting && setting->file == NULL) {
            *setting = *ngx_http_wba_setting(cmd, prev);
        }
    }

    return NGX_CONF_OK;
}


void *
ngx_http_wba_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_wba_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_wba_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->mode = NGX_CONF_UNSET_UINT;
    conf->site_mode = NGX_CONF_UNSET_UINT;

    return conf;
}


char *
ngx_http_wba_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_wba_loc_conf_t *prev = parent;
    ngx_http_wba_loc_conf_t *conf = child;

    ngx_conf_merge_uint_value(conf->mode, prev->mode, NGX_HTTP_WBA_OFF);

    /*
     * The configuration of http itself is never merged into another one, so
     * only a server block has a parent without site_mode.
     */

    if (prev->site_mode == NGX_CONF_UNSET_UINT) {
        conf->site_mode = conf->mode;
        return NGX_CONF_OK;
    }

    conf->site_mode = prev->site_mode;

    /* An inherited mode passes both checks, so file and line are set below. */

    if (conf->mode < prev->mode) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "\"web_bot_auth %V\" is weaker than \"web_bot_auth %V\" "
                      "of the block around it, a location can only be "
                      "stricter in %s:%ui",
                      &ngx_http_wba_modes[conf->mode],
                      &ngx_http_wba_modes[prev->mode], conf->file, conf->line);
        return NGX_CONF_ERROR;
    }

    if (conf->site_mode == NGX_HTTP_WBA_OFF && conf->mode != NGX_HTTP_WBA_OFF) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "\"web_bot_auth %V\" has no effect in a location of a "
                      "site that is off, \"web_bot_auth\" can only be \"off\" "
                      "there in %s:%ui",
                      &ngx_http_wba_modes[conf->mode], conf->file, conf->line);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


ngx_int_t
ngx_http_wba_init_sites(ngx_conf_t *cf)
{
    u_char                     *p;
    size_t                      size;
    ngx_str_t                   json, *site;
    ngx_uint_t                  s, i;
    ngx_array_t                 sites;
    ngx_http_wba_loc_conf_t    *wlcf;
    ngx_http_wba_srv_conf_t    *wscf;
    ngx_http_wba_main_conf_t   *wmcf;
    ngx_http_core_srv_conf_t  **cscfp;
    ngx_http_core_main_conf_t  *cmcf;

    if (ngx_array_init(&sites, cf->temp_pool, 4, sizeof(ngx_str_t)) != NGX_OK) {
        return NGX_ERROR;
    }

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    cscfp = cmcf->servers.elts;

    size = sizeof(NGX_HTTP_WBA_HELLO_START NGX_HTTP_WBA_HELLO_END) - 1;

    for (s = 0; s < cmcf->servers.nelts; s++) {

        wlcf = cscfp[s]->ctx->loc_conf[ngx_http_web_bot_auth_module.ctx_index];
        wscf = cscfp[s]->ctx->srv_conf[ngx_http_web_bot_auth_module.ctx_index];

        if (wlcf->mode == NGX_HTTP_WBA_OFF) {

            if (wscf->identity_header.len) {
                ngx_log_error(NGX_LOG_WARN, cf->log, 0,
                              "\"web_bot_auth_identity_header\" has no effect "
                              "in a server where \"web_bot_auth\" is off, and "
                              "the application behind it must not trust this "
                              "header in %s:%ui",
                              cscfp[s]->file_name, cscfp[s]->line);
            }

            continue;
        }

        if (ngx_http_wba_check_ttls(cf, wscf) != NGX_OK
            || ngx_http_wba_copy_names(cf, wscf, cscfp[s]) != NGX_OK
            || ngx_http_wba_site_json(cf, wscf, &json) != NGX_OK)
        {
            return NGX_ERROR;
        }

        /* one wait for a free lookup, at most two downloads, and a reserve */

        wscf->wait = 5000 + 3 * (wscf->fetch_timeout.file
                                 ? (ngx_msec_t) (wscf->fetch_timeout.number
                                                 / NGX_HTTP_WBA_NSEC_PER_MSEC)
                                 : NGX_HTTP_WBA_DEFAULT_FETCH_TIMEOUT);

        site = sites.elts;

        for (i = 0; i < sites.nelts; i++) {
            if (ngx_http_wba_equal(&site[i], &json)) {
                break;
            }
        }

        wscf->site = i;

        if (i < sites.nelts) {
            continue;
        }

        site = ngx_array_push(&sites);
        if (site == NULL) {
            return NGX_ERROR;
        }

        *site = json;
        size += json.len + (i ? 1 : 0);
    }

    if (sites.nelts == 0) {
        return NGX_OK;
    }

    if (size > NGX_HTTP_WBA_MAX_MESSAGE) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "the \"web_bot_auth_*\" settings of all sites need "
                      "%uz bytes together, and %d are allowed",
                      size, NGX_HTTP_WBA_MAX_MESSAGE);
        return NGX_ERROR;
    }

    if (ngx_http_wba_check_program(cf) != NGX_OK) {
        return NGX_ERROR;
    }

    p = ngx_pnalloc(cf->pool, size);
    if (p == NULL) {
        return NGX_ERROR;
    }

    wmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_web_bot_auth_module);
    wmcf->hello.data = p;
    wmcf->hello.len = size;

    p = ngx_cpymem(p, NGX_HTTP_WBA_HELLO_START,
                   sizeof(NGX_HTTP_WBA_HELLO_START) - 1);

    site = sites.elts;

    for (i = 0; i < sites.nelts; i++) {
        if (i) {
            *p++ = ',';
        }

        p = ngx_cpymem(p, site[i].data, site[i].len);
    }

    ngx_memcpy(p, NGX_HTTP_WBA_HELLO_END, sizeof(NGX_HTTP_WBA_HELLO_END) - 1);

    return NGX_OK;
}


static ngx_int_t
ngx_http_wba_check_ttls(ngx_conf_t *cf, ngx_http_wba_srv_conf_t *wscf)
{
    int64_t                  min, max;
    ngx_http_wba_setting_t  *min_ttl, *max_ttl;

    min_ttl = &wscf->min_ttl;
    max_ttl = &wscf->max_ttl;

    min = min_ttl->file ? min_ttl->number
                        : (int64_t) NGX_HTTP_WBA_DEFAULT_MIN_TTL
                          * NGX_HTTP_WBA_NSEC_PER_MSEC;
    max = max_ttl->file ? max_ttl->number
                        : (int64_t) NGX_HTTP_WBA_DEFAULT_MAX_TTL
                          * NGX_HTTP_WBA_NSEC_PER_MSEC;

    if (min <= max) {
        return NGX_OK;
    }

    if (max_ttl->file == NULL) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "\"web_bot_auth_min_ttl\" is greater than %ds, the "
                      "default of \"web_bot_auth_max_ttl\", in %s:%ui",
                      NGX_HTTP_WBA_DEFAULT_MAX_TTL / 1000,
                      min_ttl->file, min_ttl->line);

    } else if (min_ttl->file == NULL) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "\"web_bot_auth_max_ttl\" is less than %ds, the "
                      "default of \"web_bot_auth_min_ttl\", in %s:%ui",
                      NGX_HTTP_WBA_DEFAULT_MIN_TTL / 1000,
                      max_ttl->file, max_ttl->line);

    } else {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "\"web_bot_auth_min_ttl\" in %s:%ui is greater than "
                      "\"web_bot_auth_max_ttl\" in %s:%ui",
                      min_ttl->file, min_ttl->line,
                      max_ttl->file, max_ttl->line);
    }

    return NGX_ERROR;
}


/*
 * The array of server names is in cf->temp_pool and gone at run time. What its
 * elements point to is not in that pool, so a flat copy is enough.
 */

static ngx_int_t
ngx_http_wba_copy_names(ngx_conf_t *cf, ngx_http_wba_srv_conf_t *wscf,
    ngx_http_core_srv_conf_t *cscf)
{
    ngx_uint_t               i, usable;
    ngx_http_server_name_t  *name, *copy;

    wscf->names = ngx_array_create(cf->pool, cscf->server_names.nelts,
                                   sizeof(ngx_http_server_name_t));
    if (wscf->names == NULL) {
        return NGX_ERROR;
    }

    name = cscf->server_names.elts;
    usable = 0;

    for (i = 0; i < cscf->server_names.nelts; i++) {

        copy = ngx_array_push(wscf->names);
        if (copy == NULL) {
            return NGX_ERROR;
        }

        *copy = name[i];

#if (NGX_PCRE)
        if (name[i].regex) {
            usable = 1;
            continue;
        }
#endif

        if (name[i].name.len > 1
            || (name[i].name.len == 1 && name[i].name.data[0] != '_'))
        {
            usable = 1;
        }
    }

    if (!usable) {
        ngx_log_error(NGX_LOG_WARN, cf->log, 0,
                      "\"web_bot_auth\" can only verify requests for a "
                      "\"server_name\" such as \"example.com\", and this "
                      "server has none in %s:%ui",
                      cscf->file_name, cscf->line);
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_wba_site_json(ngx_conf_t *cf, ngx_http_wba_srv_conf_t *wscf,
    ngx_str_t *json)
{
    u_char                  *p;
    size_t                   len;
    ngx_str_t                name, *item;
    ngx_uint_t               i;
    ngx_command_t           *cmd;
    ngx_http_wba_setting_t  *setting;

    len = sizeof("{}") - 1;

    for (cmd = ngx_http_wba_commands; cmd->name.len; cmd++) {
        setting = ngx_http_wba_setting(cmd, wscf);

        if (setting == NULL || setting->file == NULL) {
            continue;
        }

        len += sizeof("\"\":,") - 1 + cmd->name.len;

        if (setting->list == NULL) {
            len += NGX_INT64_LEN;
            continue;
        }

        len += sizeof("[]") - 1;
        item = setting->list->elts;

        for (i = 0; i < setting->list->nelts; i++) {
            len += sizeof("\"\",") - 1 + item[i].len
                   + ngx_escape_json(NULL, item[i].data, item[i].len);
        }
    }

    p = ngx_pnalloc(cf->temp_pool, len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    json->data = p;

    *p++ = '{';

    for (cmd = ngx_http_wba_commands; cmd->name.len; cmd++) {
        setting = ngx_http_wba_setting(cmd, wscf);

        if (setting == NULL || setting->file == NULL) {
            continue;
        }

        if (p[-1] != '{') {
            *p++ = ',';
        }

        name.data = cmd->name.data + sizeof("web_bot_auth_") - 1;
        name.len = cmd->name.len - (sizeof("web_bot_auth_") - 1);

        p = ngx_sprintf(p, "\"%V\":", &name);

        if (setting->list == NULL) {
            p = ngx_sprintf(p, "%L", setting->number);
            continue;
        }

        *p++ = '[';
        item = setting->list->elts;

        for (i = 0; i < setting->list->nelts; i++) {
            if (i) {
                *p++ = ',';
            }

            *p++ = '"';
            p = (u_char *) ngx_escape_json(p, item[i].data, item[i].len);
            *p++ = '"';
        }

        *p++ = ']';
    }

    *p++ = '}';

    json->len = p - json->data;

    return NGX_OK;
}


static ngx_int_t
ngx_http_wba_check_program(ngx_conf_t *cf)
{
    char             *problem;
    ngx_err_t         err;
    ngx_file_info_t   fi;

    err = 0;

    if (ngx_file_info(NGX_HTTP_WBA_PROGRAM, &fi) == NGX_FILE_ERROR) {
        err = ngx_errno;
        problem = "cannot be found";

    } else if (!ngx_is_file(&fi)) {
        problem = "is not a regular file";

    } else if (access(NGX_HTTP_WBA_PROGRAM, X_OK) == -1) {
        err = ngx_errno;
        problem = "cannot be executed";

    } else {
        return NGX_OK;
    }

    ngx_log_error(NGX_LOG_EMERG, cf->log, err,
                  "\"web_bot_auth\" needs the program \"%s\", which %s",
                  NGX_HTTP_WBA_PROGRAM, problem);

    return NGX_ERROR;
}
