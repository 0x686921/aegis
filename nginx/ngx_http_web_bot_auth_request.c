#include "ngx_http_web_bot_auth_module.h"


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
    ngx_str_t         target, port, *host;
    ngx_uint_t        i;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *header;
    u_char            buf[sizeof(":65535") - 1];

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
     * pseudo-header, and in HTTP/1.0 when it is only in a full URL or missing.
     */

    host = NULL;
    port.len = 0;
    port.data = buf;

    if (r->headers_in.host == NULL && r->headers_in.server.len) {
        host = &r->headers_in.server;

        if (r->port) {
            port.len = ngx_sprintf(buf, ":%ui", (ngx_uint_t) r->port) - buf;
        }

        len += sizeof("Host: " CRLF) - 1 + host->len + port.len;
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

    if (host) {
        p = ngx_sprintf(p, "Host: %V%V" CRLF, host, &port);
    }

    *p++ = CR;
    *p = LF;

    return NGX_OK;
}
