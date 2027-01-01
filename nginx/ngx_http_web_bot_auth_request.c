#include "ngx_http_web_bot_auth_module.h"


static ngx_table_elt_t *ngx_http_wba_last_header(ngx_http_request_t *r,
    char *name);


ngx_uint_t
ngx_http_wba_signed(ngx_http_request_t *r)
{
    return ngx_http_wba_last_header(r, "Signature") != NULL
           || ngx_http_wba_last_header(r, "Signature-Input") != NULL;
}


/*
 * In HTTP/2 and HTTP/3 nginx itself refuses a Host that differs from the
 * pseudo-header.
 */

ngx_uint_t
ngx_http_wba_two_hosts(ngx_http_request_t *r)
{
    size_t            len;
    ngx_table_elt_t  *host;

    host = r->headers_in.host;

    if (host == NULL || r->host_end == NULL) {
        return 0;
    }

    len = r->host_end - r->host_start;

    return host->value.len != len
           || ngx_strncasecmp(host->value.data, r->host_start, len) != 0;
}


/*
 * It has the rules of ngx_hash_add_key() and ngx_hash_find_combined(), by which
 * nginx routes. An empty name fits only a request without a host, and no
 * signature is for that.
 */

ngx_uint_t
ngx_http_wba_own_host(ngx_http_request_t *r, ngx_array_t *names)
{
    ngx_str_t               *host, name;
    ngx_uint_t               i;
    ngx_http_server_name_t  *sn;

    host = &r->headers_in.server;

    if (host->len == 0) {
        return 0;
    }

    sn = names->elts;

    for (i = 0; i < names->nelts; i++) {

#if (NGX_PCRE)
        if (sn[i].regex) {

            /* ngx_http_regex_exec() would change the request's captures. */

            if (ngx_regex_exec(sn[i].regex->regex, host, NULL, 0) >= 0) {
                return 1;
            }

            continue;
        }
#endif

        name = sn[i].name;

        if (ngx_http_wba_equal(host, &name)) {
            return 1;
        }

        if (name.len < 2) {
            continue;
        }

        if (name.data[0] == '.'
            && host->len == name.len - 1
            && ngx_memcmp(host->data, name.data + 1, host->len) == 0)
        {
            return 1;
        }

        /* The server_name directive refuses a star here without a dot. */

        if (name.data[0] == '*') {
            name.data++;
            name.len--;
        }

        if (name.data[0] == '.') {
            if (host->len >= name.len
                && ngx_memcmp(host->data + host->len - name.len, name.data,
                              name.len)
                   == 0)
            {
                return 1;
            }

            continue;
        }

        if (name.data[name.len - 2] == '.' && name.data[name.len - 1] == '*') {
            name.len--;

            if (host->len >= name.len
                && ngx_memcmp(host->data, name.data, name.len) == 0)
            {
                return 1;
            }
        }
    }

    return 0;
}


/* clientScheme in aegis.go has the same rule. */

ngx_uint_t
ngx_http_wba_https(ngx_http_request_t *r, ngx_array_t *trusted_proxy)
{
    ngx_str_t        *proto;
    ngx_table_elt_t  *header;

    static ngx_str_t  https = ngx_string("https");
    static ngx_str_t  wss = ngx_string("wss");

    if (trusted_proxy
        && ngx_cidr_match(r->connection->sockaddr, trusted_proxy) == NGX_OK)
    {
        header = ngx_http_wba_last_header(r, "X-Forwarded-Proto");

        if (header) {
            proto = &header->value;

            return ngx_http_wba_equal(proto, &https)
                   || ngx_http_wba_equal(proto, &wss);
        }
    }

#if (NGX_HTTP_SSL)
    if (r->connection->ssl) {
        return 1;
    }
#endif

    return 0;
}


/*
 * nginx can log a request before it has made the list, and without memory also
 * before the last header has its lowcase_key.
 */

static ngx_table_elt_t *
ngx_http_wba_last_header(ngx_http_request_t *r, char *name)
{
    size_t            len;
    ngx_uint_t        i;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *header, *last;

    len = ngx_strlen(name);
    last = NULL;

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

        if (header[i].key.len == len
            && ngx_strncasecmp(header[i].key.data, (u_char *) name, len) == 0)
        {
            last = &header[i];
        }
    }

    return last;
}


/*
 * The line that nginx keeps has the target as the client sent it. $request_uri
 * lacks the host of a full URL. In HTTP/2 and HTTP/3 nginx makes this line
 * itself.
 */

ngx_int_t
ngx_http_wba_head(ngx_http_request_t *r, ngx_str_t *head, uint32_t *lines)
{
    u_char           *p, *last;
    size_t            len;
    ngx_str_t         target, host;
    ngx_uint_t        i;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *header;

    p = r->request_line.data + r->method_name.len;
    last = r->request_line.data + r->request_line.len;

    while (p < last && *p == ' ') {
        p++;
    }

    target.data = p;

    /* nginx refuses a request line with a space in the target. */

    while (p < last && *p != ' ') {
        p++;
    }

    target.len = p - target.data;

    len = NGX_HTTP_WBA_CHECK_SIZE
          + r->method_name.len + target.len
          + sizeof("  HTTP/1.1" CRLF CRLF) - 1;

    *lines = 0;

    /*
     * The list has no Host when an HTTP/3 client sent the host only as a
     * pseudo-header, and in HTTP/1.0 when it is only in a full URL. The
     * signature is for the host as the client sent it, and nginx changes its
     * own copy.
     */

    ngx_str_null(&host);

    if (r->headers_in.host == NULL && r->host_end) {
        host.data = r->host_start;
        host.len = r->host_end - r->host_start;

        len += sizeof("Host: " CRLF) - 1 + host.len;
        (*lines)++;
    }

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

        len += header[i].key.len + sizeof(": " CRLF) - 1 + header[i].value.len;
        (*lines)++;
    }

    if (len > NGX_HTTP_WBA_MAX_MESSAGE) {
        return NGX_DECLINED;
    }

    head->len = len - NGX_HTTP_WBA_CHECK_SIZE;

    head->data = ngx_pnalloc(r->pool, head->len);
    if (head->data == NULL) {
        return NGX_ERROR;
    }

    p = ngx_sprintf(head->data, "%V %V HTTP/1.1" CRLF,
                    &r->method_name, &target);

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

        p = ngx_sprintf(p, "%V: %V" CRLF, &header[i].key, &header[i].value);
    }

    if (host.data) {
        p = ngx_sprintf(p, "Host: %V" CRLF, &host);
    }

    *p++ = CR;
    *p = LF;

    return NGX_OK;
}
