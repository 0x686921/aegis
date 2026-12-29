#include "ngx_http_web_bot_auth_module.h"
#include <ngx_channel.h>


/* A trace of the program is one line that can be over 64 KiB. */
#define NGX_HTTP_WBA_LOG_BUFFER  (128 * 1024)

/* nginx cuts a line at NGX_MAX_ERROR_STR, with its time and process ids. */
#define NGX_HTTP_WBA_LOG_PIECE   1900

/* The C library can be older than this call, which Linux has since 5.9. */
#ifndef SYS_close_range
#define SYS_close_range  436
#endif


static void ngx_http_wba_program_release(void *data);
static ngx_uint_t ngx_http_wba_program_runs(void);
static void ngx_http_wba_program_start(ngx_cycle_t *cycle,
    ngx_core_conf_t *ccf);
static void ngx_http_wba_program_exec(ngx_core_conf_t *ccf, gid_t *groups,
    int ngroups, int control, int log);
static ngx_int_t ngx_http_wba_close_from(int first);
static void ngx_http_wba_close(ngx_socket_t *s);
static void ngx_http_wba_program_log_handler(ngx_event_t *ev);
static void ngx_http_wba_program_log(u_char *p, u_char *last);


ngx_socket_t  ngx_http_wba_control = NGX_INVALID_FILE;

/* nginx's end of the socket that is the program's standard error */
static ngx_socket_t  ngx_http_wba_log = NGX_INVALID_FILE;

/* how many cycles have a configuration that uses the module */
static ngx_uint_t  ngx_http_wba_users;

/* the configured owner of the program that was started last */
static ngx_uid_t  ngx_http_wba_uid;
static ngx_gid_t  ngx_http_wba_gid;


ngx_int_t
ngx_http_wba_program_init(ngx_cycle_t *cycle)
{
    ngx_core_conf_t           *ccf;
    ngx_pool_cleanup_t        *cln;
    ngx_http_wba_main_conf_t  *wmcf;

    wmcf = ngx_http_cycle_get_module_main_conf(cycle,
                                               ngx_http_web_bot_auth_module);

    if (ngx_test_config || wmcf == NULL || wmcf->hello.len == 0) {
        return NGX_OK;
    }

    /* An error would end nginx, also on a reload, so there is none below. */

    cln = ngx_pool_cleanup_add(cycle->pool, 0);
    if (cln == NULL) {
        ngx_log_error(NGX_LOG_ALERT, cycle->log, ngx_errno,
                      "cannot start \"%s\", ngx_pool_cleanup_add() failed",
                      NGX_HTTP_WBA_PROGRAM);
        return NGX_OK;
    }

    cln->handler = ngx_http_wba_program_release;
    ngx_http_wba_users++;

    ccf = (ngx_core_conf_t *) ngx_get_conf(cycle->conf_ctx, ngx_core_module);

    /*
     * The program of another user goes on for old workers and ends with the
     * last of them. Without root nginx never sets user and group.
     */

    if (!ngx_http_wba_program_runs()
        || ccf->user != ngx_http_wba_uid
        || ccf->group != ngx_http_wba_gid)
    {
        ngx_http_wba_close(&ngx_http_wba_control);
        ngx_http_wba_close(&ngx_http_wba_log);

        ngx_http_wba_program_start(cycle, ccf);
    }

    return NGX_OK;
}


/*
 * On a reload nginx destroys the pool of the old cycle after init_module of the
 * new one, so the program goes on when both use the module with one user.
 */

static void
ngx_http_wba_program_release(void *data)
{
    if (--ngx_http_wba_users) {
        return;
    }

    /*
     * The program ends when all processes of nginx have closed the control
     * socket. A shutdown would end it for old workers too.
     */

    ngx_http_wba_close(&ngx_http_wba_control);
    ngx_http_wba_close(&ngx_http_wba_log);
}


static ngx_uint_t
ngx_http_wba_program_runs(void)
{
    u_char  c;

    if (ngx_http_wba_control == NGX_INVALID_FILE) {
        return 0;
    }

    /* The program sends nothing here, so there is only its end to read. */

    return recv(ngx_http_wba_control, &c, 1, MSG_PEEK|MSG_DONTWAIT) == -1
           && ngx_socket_errno == NGX_EAGAIN;
}


static void
ngx_http_wba_program_start(ngx_cycle_t *cycle, ngx_core_conf_t *ccf)
{
    int              ngroups;
    char            *failed;
    gid_t           *groups;
    ngx_pid_t        pid;
    ngx_socket_t     control[2], log[2];
    struct timeval   tv;

    control[0] = control[1] = NGX_INVALID_FILE;
    log[0] = log[1] = NGX_INVALID_FILE;

    groups = NULL;
    ngroups = 0;

    if (geteuid() == 0) {

        /* The first call has no room for a group and only counts them. */

        (void) getgrouplist(ccf->username, ccf->group, NULL, &ngroups);

        groups = ngx_palloc(cycle->pool, ngroups * sizeof(gid_t));
        if (groups == NULL) {
            failed = "ngx_palloc()";
            goto failed;
        }

        if (getgrouplist(ccf->username, ccf->group, groups, &ngroups) == -1) {
            failed = "getgrouplist()";
            goto failed;
        }
    }

    /* A live upgrade must not hand these to the new nginx. */

    if (socketpair(AF_UNIX, SOCK_SEQPACKET|SOCK_CLOEXEC, 0, control) == -1
        || socketpair(AF_UNIX, SOCK_SEQPACKET|SOCK_CLOEXEC, 0, log) == -1)
    {
        failed = "socketpair()";
        goto failed;
    }

    /* The program loses a line rather than wait for a worker that is stuck. */

    tv.tv_sec = 1;
    tv.tv_usec = 0;

    if (setsockopt(log[1], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == -1) {
        failed = "setsockopt(SO_SNDTIMEO)";
        goto failed;
    }

    pid = fork();

    if (pid == -1) {
        failed = "fork()";
        goto failed;
    }

    if (pid == 0) {
        ngx_http_wba_program_exec(ccf, groups, ngroups, control[1], log[1]);
    }

    ngx_http_wba_control = control[0];
    ngx_http_wba_log = log[0];
    ngx_http_wba_uid = ccf->user;
    ngx_http_wba_gid = ccf->group;

    ngx_http_wba_close(&control[1]);
    ngx_http_wba_close(&log[1]);

    return;

failed:

    ngx_log_error(NGX_LOG_ALERT, cycle->log, ngx_errno,
                  "cannot start \"%s\", %s failed",
                  NGX_HTTP_WBA_PROGRAM, failed);

    ngx_http_wba_close(&control[0]);
    ngx_http_wba_close(&control[1]);
    ngx_http_wba_close(&log[0]);
    ngx_http_wba_close(&log[1]);
}


/*
 * Runs in the child and never returns. It calls only what is safe after a fork
 * of a process that can have other threads.
 */

static void
ngx_http_wba_program_exec(ngx_core_conf_t *ccf, gid_t *groups, int ngroups,
    int control, int log)
{
    int                signo, null;
    char              *failed;
    u_char            *p, *last;
    sigset_t           set;
    ngx_err_t          err;
    struct sigaction   sa;
    u_char             line[NGX_MAX_ERROR_STR];

    static char  *argv[] = { "aegis-verifier", NULL };
    static char  *envp[] = { NULL };

    /* A signal to the process group of nginx would end the program. */

    failed = "setsid()";
    if (setsid() == -1) {
        goto failed;
    }

    /*
     * execve() keeps ignored and blocked signals. The handlers are nginx's own
     * and must be gone before signals can arrive.
     */

    ngx_memzero(&sa, sizeof(struct sigaction));
    sa.sa_handler = SIG_DFL;
    sigemptyset(&sa.sa_mask);

    for (signo = 1; signo < NSIG; signo++) {
        /* This fails only for signals that no process can change. */
        (void) sigaction(signo, &sa, NULL);
    }

    sigemptyset(&set);

    failed = "sigprocmask()";
    if (sigprocmask(SIG_SETMASK, &set, NULL) == -1) {
        goto failed;
    }

    /*
     * nginx has 0 to 2 open, and these two are the higher ones of their pairs.
     * So both are above 3, and neither call closes what the next one needs.
     */

    failed = "dup2()";
    if (dup2(log, 2) == -1 || dup2(control, 3) == -1) {
        goto failed;
    }

    failed = "open(\"/dev/null\")";
    null = open("/dev/null", O_RDWR);
    if (null == -1) {
        goto failed;
    }

    failed = "dup2()";
    if (dup2(null, 0) == -1 || dup2(null, 1) == -1) {
        goto failed;
    }

    failed = "closing descriptors";
    if (ngx_http_wba_close_from(4) != NGX_OK) {
        goto failed;
    }

    /* Capabilities that an ordinary user got for nginx survive execve(). */

    failed = "prctl(PR_CAP_AMBIENT_CLEAR_ALL)";
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) == -1) {
        goto failed;
    }

    if (geteuid() == 0) {

        failed = "setgroups()";
        if (setgroups(ngroups, groups) == -1) {
            goto failed;
        }

        failed = "setgid()";
        if (setgid(ccf->group) == -1) {
            goto failed;
        }

        failed = "setuid()";
        if (setuid(ccf->user) == -1) {
            goto failed;
        }
    }

    failed = "execve()";
    (void) execve(NGX_HTTP_WBA_PROGRAM, argv, envp);

failed:

    err = ngx_errno;
    last = line + sizeof(line);

    p = ngx_slprintf(line, last, "aegis-verifier: cannot start \"%s\", "
                     "%s failed", NGX_HTTP_WBA_PROGRAM, failed);
    p = ngx_log_errno(p, last, err);

    (void) ngx_write_fd(STDERR_FILENO, line, p - line);

    _exit(1);
}


/*
 * Closes all descriptors from first on. The limit can be a billion, so this
 * never tries them one by one.
 */

static ngx_int_t
ngx_http_wba_close_from(int first)
{
    int             dir, fd;
    long            n;
    u_char         *p;
    struct dirent  *entry;

    union {
        struct dirent  entry;
        u_char         data[4096];
    } buf;

    if (syscall(SYS_close_range, first, ~0U, 0) == 0) {
        return NGX_OK;
    }

    dir = open("/proc/self/fd", O_RDONLY|O_DIRECTORY);
    if (dir == -1) {
        return NGX_ERROR;
    }

    /* readdir() can allocate memory, which is not safe after a fork. */

    for ( ;; ) {
        n = syscall(SYS_getdents64, dir, buf.data, sizeof(buf));

        if (n == -1) {
            return NGX_ERROR;
        }

        if (n == 0) {
            break;
        }

        for (p = buf.data; p < buf.data + n; p += entry->d_reclen) {
            entry = (struct dirent *) p;

            /* This is NGX_ERROR for the folder itself and its parent. */
            fd = ngx_atoi((u_char *) entry->d_name,
                          ngx_strlen(entry->d_name));

            if (fd >= first && fd != dir) {
                /* Linux frees the descriptor also when this fails. */
                (void) close(fd);
            }
        }
    }

    (void) close(dir);

    return NGX_OK;
}


static void
ngx_http_wba_close(ngx_socket_t *s)
{
    if (*s == NGX_INVALID_FILE) {
        return;
    }

    if (ngx_close_socket(*s) == -1) {
        ngx_log_error(NGX_LOG_ALERT, ngx_cycle->log, ngx_socket_errno,
                      ngx_close_socket_n " failed");
    }

    *s = NGX_INVALID_FILE;
}


void
ngx_http_wba_program_read_log(ngx_cycle_t *cycle)
{
    if (ngx_http_wba_log == NGX_INVALID_FILE) {
        return;
    }

    /*
     * nginx logs why this fails. A worker without it works, and the others read
     * the same socket.
     */

    (void) ngx_add_channel_event(cycle, ngx_http_wba_log, NGX_READ_EVENT,
                                 ngx_http_wba_program_log_handler);
}


static void
ngx_http_wba_program_log_handler(ngx_event_t *ev)
{
    ssize_t            n;
    ngx_err_t          err;
    ngx_connection_t  *c;

    static u_char  buf[NGX_HTTP_WBA_LOG_BUFFER];

    c = ev->data;

    /*
     * nginx calls this again while there is more to read. A loop here would
     * keep the worker from its requests for as long as the program logs.
     */

    n = recv(c->fd, buf, sizeof(buf), MSG_DONTWAIT);

    if (n > 0) {
        ngx_http_wba_program_log(buf, buf + n);
        return;
    }

    if (n == -1) {
        err = ngx_socket_errno;

        if (err == NGX_EAGAIN) {
            return;
        }

        ngx_log_error(NGX_LOG_ALERT, ngx_cycle->log, err,
                      "recv() from the log of aegis-verifier failed");
    }

    /*
     * The program has ended. Other processes of nginx have the socket too, and
     * then closing it does not take it out of epoll.
     */

    if (ngx_event_flags & NGX_USE_EPOLL_EVENT) {
        ngx_del_conn(c, 0);
    }

    ngx_close_connection(c);
    ngx_http_wba_log = NGX_INVALID_FILE;
}


static void
ngx_http_wba_program_log(u_char *p, u_char *last)
{
    u_char  *d, *end, piece[NGX_HTTP_WBA_LOG_PIECE];

    end = piece + sizeof(piece);

    if (last[-1] == LF) {
        last--;
    }

    while (p < last) {

        for (d = piece; p < last && d < end; p++) {

            /* A line break would let one line start a second one. */

            if (*p < 0x20 || *p == 0x7f) {

                if (end - d < (ssize_t) (sizeof("\\xNN") - 1)) {
                    break;
                }

                d = ngx_sprintf(d, "\\x%02Xd", *p);

            } else {
                *d++ = *p;
            }
        }

        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0, "%*s",
                      (size_t) (d - piece), piece);
    }
}
