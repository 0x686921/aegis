#include "ngx_http_web_bot_auth_module.h"


/* The messages are described in cmd/aegis-verifier/message.go. */

#define NGX_HTTP_WBA_CHECK        1
#define NGX_HTTP_WBA_CANCEL       2
#define NGX_HTTP_WBA_CANCEL_SIZE  9

#define NGX_HTTP_WBA_READY        1
#define NGX_HTTP_WBA_REFUSED      2

/* the fields of an answer */
enum {
    NGX_HTTP_WBA_F_OUTCOME = 0,
    NGX_HTTP_WBA_F_REASON,
    NGX_HTTP_WBA_F_AGENT,
    NGX_HTTP_WBA_F_KEYID,
    NGX_HTTP_WBA_F_LABEL,
    NGX_HTTP_WBA_F_ENFORCE,
    NGX_HTTP_WBA_F_REQUIRE,
    NGX_HTTP_WBA_FIELDS
};

/* the shortest time between two hellos, and the longest wait for ready */
#define NGX_HTTP_WBA_PAUSE        1000


/* a message that is not sent yet */

struct ngx_http_wba_message_s {
    ngx_queue_t              queue;
    ngx_http_wba_check_t    *check;            /* NULL for a cancel */
    size_t                   len;
    u_char                   data[1];
};


typedef struct {
    ngx_connection_t        *connection;       /* NULL when there is none */
    ngx_str_t               *hello;

    ngx_event_t              hello_timer;
    ngx_event_t              ready_timer;

    /* the checks that wait, by id, also those that are not sent yet */
    ngx_rbtree_t             checks;
    ngx_rbtree_node_t        sentinel;
    uint64_t                 last_id;

    /* While it is not empty and ready is set, the write event is active. */
    ngx_queue_t              unsent;

    unsigned                 ready:1;          /* the program has said it */
    unsigned                 late:1;           /* it did not in time */
    unsigned                 over:1;           /* there is no next hello */
} ngx_http_wba_link_t;


static void ngx_http_wba_link_hello(void);
static void ngx_http_wba_link_connect(void);
static ngx_int_t ngx_http_wba_link_send_hello(ngx_socket_t s);
static void ngx_http_wba_link_hello_handler(ngx_event_t *ev);
static void ngx_http_wba_link_ready_handler(ngx_event_t *ev);
static void ngx_http_wba_link_read_handler(ngx_event_t *ev);
static void ngx_http_wba_link_write_handler(ngx_event_t *ev);
static void ngx_http_wba_link_check_handler(ngx_event_t *ev);
static ngx_int_t ngx_http_wba_link_answer(u_char *p, u_char *last);
static ngx_int_t ngx_http_wba_link_status(ngx_str_t *value);
static ngx_http_wba_check_t *ngx_http_wba_link_find(uint64_t id);
static void ngx_http_wba_link_remove(ngx_http_wba_check_t *check);
static ngx_http_wba_message_t *ngx_http_wba_link_message(size_t len);
static void ngx_http_wba_link_push(ngx_http_wba_message_t *m);
static void ngx_http_wba_link_send(void);
static void ngx_http_wba_link_close(void);
static void ngx_http_wba_link_lost(void);
static void ngx_http_wba_link_fail(void);


static ngx_http_wba_link_t  ngx_http_wba_link;


ngx_int_t
ngx_http_wba_link_init(ngx_cycle_t *cycle)
{
    ngx_http_wba_link_t       *link;
    ngx_http_wba_main_conf_t  *wmcf;

    wmcf = ngx_http_cycle_get_module_main_conf(cycle,
                                               ngx_http_web_bot_auth_module);

    /* The processes for the cache get no requests. */

    if (ngx_process == NGX_PROCESS_HELPER
        || wmcf == NULL || wmcf->hello.len == 0)
    {
        return NGX_OK;
    }

    link = &ngx_http_wba_link;

    link->hello = &wmcf->hello;

    ngx_rbtree_init(&link->checks, &link->sentinel, ngx_rbtree_insert_value);
    ngx_queue_init(&link->unsent);

    /* Neither timer keeps a worker that shuts down. The one of a check does. */

    link->hello_timer.handler = ngx_http_wba_link_hello_handler;
    link->hello_timer.data = link;
    link->hello_timer.log = cycle->log;
    link->hello_timer.cancelable = 1;

    link->ready_timer.handler = ngx_http_wba_link_ready_handler;
    link->ready_timer.data = link;
    link->ready_timer.log = cycle->log;
    link->ready_timer.cancelable = 1;

    ngx_http_wba_link_hello();

    return NGX_OK;
}


static void
ngx_http_wba_link_hello(void)
{
    ngx_http_wba_link_t  *link;

    link = &ngx_http_wba_link;

    ngx_http_wba_link_connect();

    /*
     * The pause begins after the hello. Without the update it would begin with
     * the event that runs now.
     */

    ngx_time_update();

    /* nginx would keep a timer that is set to almost the same time. */

    if (link->hello_timer.timer_set) {
        ngx_del_timer(&link->hello_timer);
    }

    ngx_add_timer(&link->hello_timer, NGX_HTTP_WBA_PAUSE);
}


static void
ngx_http_wba_link_connect(void)
{
    ngx_int_t          rc;
    ngx_socket_t       s[2];
    ngx_connection_t  *c;

    if (socketpair(AF_UNIX, SOCK_SEQPACKET|SOCK_CLOEXEC, 0, s) == -1) {
        ngx_log_error(NGX_LOG_ALERT, ngx_cycle->log, ngx_socket_errno,
                      "socketpair() for aegis-verifier failed");
        return;
    }

    c = ngx_get_connection(s[0], ngx_cycle->log);

    if (c == NULL) {
        ngx_http_wba_close(&s[0]);
        ngx_http_wba_close(&s[1]);
        return;
    }

    c->read->handler = ngx_http_wba_link_read_handler;
    c->write->handler = ngx_http_wba_link_write_handler;
    c->read->log = ngx_cycle->log;
    c->write->log = ngx_cycle->log;

    /* A worker that shuts down does not report a channel as left open. */

    c->read->channel = 1;
    c->write->channel = 1;

    rc = ngx_add_event(c->read, NGX_READ_EVENT, 0);

    if (rc == NGX_OK) {
        rc = ngx_http_wba_link_send_hello(s[1]);
    }

    /* With a copy of it here, the worker would never see its end closed. */

    ngx_http_wba_close(&s[1]);

    if (rc != NGX_OK) {
        ngx_close_connection(c);
        return;
    }

    ngx_http_wba_link.connection = c;
}


static ngx_int_t
ngx_http_wba_link_send_hello(ngx_socket_t s)
{
    ngx_err_t             err;
    struct iovec          iov[1];
    struct msghdr         msg;
    ngx_http_wba_link_t  *link;

    union {
        struct cmsghdr    cm;
        char              space[CMSG_SPACE(sizeof(int))];
    } cmsg;

    link = &ngx_http_wba_link;

    ngx_memzero(&msg, sizeof(struct msghdr));
    ngx_memzero(&cmsg, sizeof(cmsg));

    iov[0].iov_base = link->hello->data;
    iov[0].iov_len = link->hello->len;

    msg.msg_iov = iov;
    msg.msg_iovlen = 1;
    msg.msg_control = &cmsg;
    msg.msg_controllen = sizeof(cmsg);

    cmsg.cm.cmsg_len = CMSG_LEN(sizeof(int));
    cmsg.cm.cmsg_level = SOL_SOCKET;
    cmsg.cm.cmsg_type = SCM_RIGHTS;
    ngx_memcpy(CMSG_DATA(&cmsg.cm), &s, sizeof(int));

    /* All workers share the open socket, so it stays a blocking one. */

    if (sendmsg(ngx_http_wba_control, &msg, MSG_DONTWAIT|MSG_NOSIGNAL) != -1) {
        return NGX_OK;
    }

    err = ngx_socket_errno;

    if (err == NGX_EAGAIN) {
        return NGX_AGAIN;
    }

    /* The socket is NGX_INVALID_FILE when nginx could not start the program. */

    if (err == NGX_EPIPE || err == NGX_ECONNRESET || err == EBADF) {
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                      "aegis-verifier is not running, reload nginx to start it "
                      "again, no request can be verified until then");

        link->over = 1;
        ngx_http_wba_link_fail();

        return NGX_ERROR;
    }

    ngx_log_error(NGX_LOG_ALERT, ngx_cycle->log, err,
                  "sendmsg() to aegis-verifier failed");

    return NGX_ERROR;
}


static void
ngx_http_wba_link_hello_handler(ngx_event_t *ev)
{
    ngx_http_wba_link_t  *link;

    link = &ngx_http_wba_link;

    if (link->connection == NULL && !link->over) {
        ngx_http_wba_link_hello();
    }
}


static void
ngx_http_wba_link_ready_handler(ngx_event_t *ev)
{
    ngx_http_wba_link.late = 1;
    ngx_http_wba_link_fail();
}


static void
ngx_http_wba_link_read_handler(ngx_event_t *ev)
{
    ssize_t               n;
    ngx_err_t             err;
    ngx_connection_t     *c;
    ngx_http_wba_link_t  *link;

    static u_char  buf[NGX_HTTP_WBA_MAX_MESSAGE];

    c = ev->data;
    link = &ngx_http_wba_link;

    /*
     * nginx calls this again while there is more to read. A loop here would
     * keep the worker from its requests for as long as the program sends. With
     * MSG_TRUNC the length is that of the packet, also when it is cut.
     */

    n = recv(c->fd, buf, sizeof(buf), MSG_DONTWAIT|MSG_TRUNC);

    if (n == -1) {
        err = ngx_socket_errno;

        if (err == NGX_EAGAIN) {
            return;
        }

        if (err != NGX_ECONNRESET) {
            ngx_log_error(NGX_LOG_ALERT, ngx_cycle->log, err,
                          "recv() from aegis-verifier failed");
        }
    }

    if (link->ready) {
        if (n <= 0 || n > (ssize_t) sizeof(buf)
            || ngx_http_wba_link_answer(buf, buf + n) != NGX_OK)
        {
            ngx_http_wba_link_lost();
        }

        return;
    }

    if (n == 1 && buf[0] == NGX_HTTP_WBA_READY) {
        link->ready = 1;
        link->late = 0;

        if (link->ready_timer.timer_set) {
            ngx_del_timer(&link->ready_timer);
        }

        ngx_http_wba_link_send();

        return;
    }

    if (n == 1 && buf[0] == NGX_HTTP_WBA_REFUSED) {
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                      "aegis-verifier refused the settings of this worker, "
                      "restart nginx, a reload is not enough, no request can "
                      "be verified until then");

        link->over = 1;
        ngx_http_wba_link_close();

        return;
    }

    ngx_http_wba_link_lost();
}


static void
ngx_http_wba_link_write_handler(ngx_event_t *ev)
{
    ngx_http_wba_link_send();
}


/* returns NGX_ERROR when the answer breaks the format */

static ngx_int_t
ngx_http_wba_link_answer(u_char *p, u_char *last)
{
    size_t                  len;
    uint64_t                id;
    ngx_int_t               enforce, require;
    ngx_str_t               field[NGX_HTTP_WBA_FIELDS], *agent;
    ngx_uint_t              i, outcome;
    ngx_http_wba_check_t   *check;
    ngx_http_wba_answer_t  *answer;

    if (last - p < (ssize_t) sizeof(uint64_t)) {
        return NGX_ERROR;
    }

    ngx_memcpy(&id, p, sizeof(uint64_t));
    p += sizeof(uint64_t);

    for (i = 0; i < NGX_HTTP_WBA_FIELDS; i++) {

        if (i) {
            if (p == last) {
                return NGX_ERROR;
            }

            p++;
        }

        field[i].data = p;

        while (p < last && *p != LF) {
            p++;
        }

        field[i].len = p - field[i].data;
    }

    if (p != last) {
        return NGX_ERROR;
    }

    for (outcome = 0; outcome < NGX_HTTP_WBA_OUTCOMES; outcome++) {
        if (ngx_http_wba_equal(&field[NGX_HTTP_WBA_F_OUTCOME],
                               &ngx_http_wba_outcomes[outcome]))
        {
            break;
        }
    }

    if (outcome == NGX_HTTP_WBA_OUTCOMES) {
        return NGX_ERROR;
    }

    enforce = ngx_http_wba_link_status(&field[NGX_HTTP_WBA_F_ENFORCE]);
    require = ngx_http_wba_link_status(&field[NGX_HTTP_WBA_F_REQUIRE]);

    if (enforce == NGX_ERROR || require == NGX_ERROR) {
        return NGX_ERROR;
    }

    if (outcome == NGX_HTTP_WBA_VERIFIED) {

        if (enforce || require || field[NGX_HTTP_WBA_F_REASON].len) {
            return NGX_ERROR;
        }

        agent = &field[NGX_HTTP_WBA_F_AGENT];

        if (agent->len < sizeof("https://") - 1
            || ngx_strncmp(agent->data, "https://", sizeof("https://") - 1)
               != 0)
        {
            return NGX_ERROR;
        }

        for (i = 0; i < agent->len; i++) {
            if (agent->data[i] <= 0x20 || agent->data[i] >= 0x7f) {
                return NGX_ERROR;
            }
        }

    } else {
        field[NGX_HTTP_WBA_F_AGENT].len = 0;
        field[NGX_HTTP_WBA_F_KEYID].len = 0;
        field[NGX_HTTP_WBA_F_LABEL].len = 0;
    }

    check = ngx_http_wba_link_find(id);

    /*
     * An answer can come after the cancel of its check was sent. One to a check
     * that is still unsent belongs to nothing.
     */

    if (check == NULL || check->message) {
        return NGX_OK;
    }

    ngx_http_wba_link_remove(check);

    answer = &check->answer;

    len = field[NGX_HTTP_WBA_F_REASON].len + field[NGX_HTTP_WBA_F_AGENT].len
          + field[NGX_HTTP_WBA_F_KEYID].len + field[NGX_HTTP_WBA_F_LABEL].len;

    p = ngx_pnalloc(check->pool, len);

    if (p == NULL) {
        ngx_http_wba_unverified(answer, "other");

    } else {
        for (i = NGX_HTTP_WBA_F_REASON; i <= NGX_HTTP_WBA_F_LABEL; i++) {
            ngx_memcpy(p, field[i].data, field[i].len);
            field[i].data = p;
            p += field[i].len;
        }

        answer->outcome = outcome;
        answer->reason = field[NGX_HTTP_WBA_F_REASON];
        answer->agent = field[NGX_HTTP_WBA_F_AGENT];
        answer->keyid = field[NGX_HTTP_WBA_F_KEYID];
        answer->label = field[NGX_HTTP_WBA_F_LABEL];
        answer->enforce = enforce;
        answer->require = require;
    }

    check->done(check);

    return NGX_OK;
}


static ngx_int_t
ngx_http_wba_link_status(ngx_str_t *value)
{
    ngx_int_t  status;

    if (value->len == 1 && value->data[0] == '0') {
        return 0;
    }

    if (value->len != 3) {
        return NGX_ERROR;
    }

    status = ngx_atoi(value->data, value->len);

    return (status >= 400 && status <= 599) ? status : NGX_ERROR;
}


/* returns NGX_AGAIN, or NGX_DECLINED when the answer is there */

ngx_int_t
ngx_http_wba_link_ask(ngx_http_wba_check_t *check,
    ngx_http_wba_srv_conf_t *wscf, ngx_uint_t https, uint32_t lines,
    ngx_str_t *head)
{
    u_char                  *p;
    ngx_http_wba_link_t     *link;
    ngx_http_wba_message_t  *m;

    link = &ngx_http_wba_link;

    /* It stays the answer unless the program sends another one. */

    ngx_http_wba_unverified(&check->answer, "verifier_unavailable");

    if (link->late || link->over) {
        return NGX_DECLINED;
    }

    m = ngx_http_wba_link_message(NGX_HTTP_WBA_CHECK_SIZE + head->len);
    if (m == NULL) {
        ngx_http_wba_unverified(&check->answer, "other");
        return NGX_DECLINED;
    }

    check->id = ++link->last_id;
    check->message = m;
    m->check = check;

    p = m->data;

    *p++ = NGX_HTTP_WBA_CHECK;
    p = ngx_cpymem(p, &check->id, sizeof(uint64_t));
    *p++ = https ? 1 : 0;
    p = ngx_cpymem(p, &wscf->site, sizeof(uint32_t));
    p = ngx_cpymem(p, &lines, sizeof(uint32_t));
    ngx_memcpy(p, head->data, head->len);

    check->node.key = check->id;
    ngx_rbtree_insert(&link->checks, &check->node);

    check->timer.handler = ngx_http_wba_link_check_handler;
    check->timer.data = check;
    check->timer.log = ngx_cycle->log;
    ngx_add_timer(&check->timer, wscf->wait);

    /* The worker as a whole waits for ready, so a later check adds nothing. */

    if (!link->ready && !link->ready_timer.timer_set) {
        ngx_add_timer(&link->ready_timer, NGX_HTTP_WBA_PAUSE);
    }

    ngx_http_wba_link_push(m);

    return NGX_AGAIN;
}


void
ngx_http_wba_link_cancel(ngx_http_wba_check_t *check)
{
    uint64_t                 id;
    ngx_http_wba_message_t  *m;

    /* ngx_http_wba_link_fail() has posted it. */

    if (check->timer.posted) {
        ngx_delete_posted_event(&check->timer);
    }

    if (check->id == 0) {
        return;
    }

    id = check->id;
    m = check->message;

    ngx_http_wba_link_remove(check);

    if (m) {
        ngx_queue_remove(&m->queue);
        ngx_free(m);
        return;
    }

    m = ngx_http_wba_link_message(NGX_HTTP_WBA_CANCEL_SIZE);

    if (m == NULL) {
        /* The program must not miss a cancel while the connection lives. */
        ngx_http_wba_link_lost();
        return;
    }

    m->data[0] = NGX_HTTP_WBA_CANCEL;
    ngx_memcpy(&m->data[1], &id, sizeof(uint64_t));

    ngx_http_wba_link_push(m);
}


/* It runs when a check has waited too long or was posted. */

static void
ngx_http_wba_link_check_handler(ngx_event_t *ev)
{
    ngx_http_wba_check_t  *check;

    check = ev->data;

    ngx_http_wba_link_cancel(check);

    check->done(check);
}


static ngx_http_wba_check_t *
ngx_http_wba_link_find(uint64_t id)
{
    ngx_rbtree_node_t     *node, *sentinel;
    ngx_http_wba_check_t  *check;

    node = ngx_http_wba_link.checks.root;
    sentinel = ngx_http_wba_link.checks.sentinel;

    while (node != sentinel) {

        check = ngx_rbtree_data(node, ngx_http_wba_check_t, node);

        if (id == check->id) {
            return check;
        }

        node = (id < check->id) ? node->left : node->right;
    }

    return NULL;
}


static void
ngx_http_wba_link_remove(ngx_http_wba_check_t *check)
{
    ngx_rbtree_delete(&ngx_http_wba_link.checks, &check->node);

    check->id = 0;
    check->message = NULL;

    if (check->timer.timer_set) {
        ngx_del_timer(&check->timer);
    }
}


static ngx_http_wba_message_t *
ngx_http_wba_link_message(size_t len)
{
    ngx_http_wba_message_t  *m;

    m = ngx_alloc(offsetof(ngx_http_wba_message_t, data) + len, ngx_cycle->log);
    if (m == NULL) {
        return NULL;
    }

    m->check = NULL;
    m->len = len;

    return m;
}


static void
ngx_http_wba_link_push(ngx_http_wba_message_t *m)
{
    ngx_http_wba_link_t  *link;

    link = &ngx_http_wba_link;

    ngx_queue_insert_tail(&link->unsent, &m->queue);

    /*
     * Before ready the program can still refuse the worker, and then a message
     * would make the refusal look like a crash.
     */

    if (link->ready && !link->connection->write->active) {
        ngx_http_wba_link_send();
    }
}


/*
 * Sends one message. nginx calls it again while there are more, and in between
 * the worker can do other work.
 */

static void
ngx_http_wba_link_send(void)
{
    ngx_int_t                rc;
    ngx_err_t                err;
    ngx_queue_t             *q;
    ngx_event_t             *wev;
    ngx_http_wba_link_t     *link;
    ngx_http_wba_message_t  *m;

    link = &ngx_http_wba_link;
    wev = link->connection->write;

    /* A cancel can have removed the last one. */

    if (!ngx_queue_empty(&link->unsent)) {

        q = ngx_queue_head(&link->unsent);
        m = ngx_queue_data(q, ngx_http_wba_message_t, queue);

        if (send(link->connection->fd, m->data, m->len,
                 MSG_DONTWAIT|MSG_NOSIGNAL)
            != -1)
        {
            if (m->check) {
                m->check->message = NULL;
            }

            ngx_queue_remove(q);
            ngx_free(m);

        } else {
            err = ngx_socket_errno;

            if (err != NGX_EAGAIN) {

                if (err != NGX_EPIPE && err != NGX_ECONNRESET) {
                    ngx_log_error(NGX_LOG_ALERT, ngx_cycle->log, err,
                                  "send() to aegis-verifier failed");
                }

                ngx_http_wba_link_lost();
                return;
            }
        }
    }

    /* The write event would fire all the time while nothing is unsent. */

    if (ngx_queue_empty(&link->unsent)) {
        rc = wev->active ? ngx_del_event(wev, NGX_WRITE_EVENT, 0) : NGX_OK;

    } else {
        rc = wev->active ? NGX_OK : ngx_add_event(wev, NGX_WRITE_EVENT, 0);
    }

    if (rc != NGX_OK) {
        ngx_http_wba_link_lost();
    }
}


static void
ngx_http_wba_link_close(void)
{
    ngx_http_wba_link_t  *link;

    link = &ngx_http_wba_link;

    ngx_close_connection(link->connection);

    link->connection = NULL;
    link->ready = 0;

    ngx_http_wba_link_fail();
}


static void
ngx_http_wba_link_lost(void)
{
    ngx_uint_t            ready;
    ngx_http_wba_link_t  *link;

    link = &ngx_http_wba_link;

    ready = link->ready;

    ngx_http_wba_link_close();

    /*
     * A program that was ready is started again and takes the next hello. Else
     * the timer says it, unless the pause is over.
     */

    if (ready || !link->hello_timer.timer_set) {
        ngx_http_wba_link_hello();
    }
}


/*
 * Ends the wait of all checks. nginx calls their handlers later, because done
 * can end other requests and ask about new ones.
 */

static void
ngx_http_wba_link_fail(void)
{
    ngx_queue_t             *q;
    ngx_rbtree_node_t       *node;
    ngx_http_wba_link_t     *link;
    ngx_http_wba_check_t    *check;
    ngx_http_wba_message_t  *m;

    link = &ngx_http_wba_link;

    while (!ngx_queue_empty(&link->unsent)) {
        q = ngx_queue_head(&link->unsent);
        m = ngx_queue_data(q, ngx_http_wba_message_t, queue);

        ngx_queue_remove(q);
        ngx_free(m);
    }

    while (link->checks.root != link->checks.sentinel) {
        node = ngx_rbtree_min(link->checks.root, link->checks.sentinel);
        check = ngx_rbtree_data(node, ngx_http_wba_check_t, node);

        ngx_http_wba_link_remove(check);
        ngx_post_event(&check->timer, &ngx_posted_events);
    }
}
