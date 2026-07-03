/*
 * NFC + BLE two-factor authentication daemon.
 *
 * Bridges NFC scan events from the M4 coprocessor (received over RPMsg) to
 * a BLE proximity check for a known phone, and writes the result back over
 * the same RPMsg channel. See PROTOCOL.md for the wire format the M4 side
 * must implement.
 */

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <gio/gio.h>

#define CONFIG_PATH "/etc/nfc-ble-authd.conf"
#define LOG_PATH "/var/log/nfc-ble-authd.log"
#define RPMSG_CREATE_EPT_BIN "/usr/bin/rpmsg_create_ept"
#define ENDPOINT_WAIT_TIMEOUT_S 5
#define ENDPOINT_POLL_INTERVAL_US 200000
#define MAX_RPMSG_NODES 32

typedef struct {
    char phone_mac[32];
    double scan_timeout_s;
    char rpmsg_ctrl_dev[64];
    char rpmsg_ept_name[64];
    char rpmsg_addr[16];
} config_t;

static FILE *log_fp;

static void log_open(void)
{
    log_fp = fopen(LOG_PATH, "a");
    if (!log_fp)
        log_fp = stderr;
    setvbuf(log_fp, NULL, _IOLBF, 0);
}

static void log_msg(const char *fmt, ...)
{
    time_t now = time(NULL);
    struct tm tm_now;
    char timebuf[32];
    va_list ap;

    localtime_r(&now, &tm_now);
    strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S", &tm_now);
    fprintf(log_fp, "%s ", timebuf);

    va_start(ap, fmt);
    vfprintf(log_fp, fmt, ap);
    va_end(ap);

    fprintf(log_fp, "\n");
}

/* ---- config ---- */

static void set_default_config(config_t *cfg)
{
    cfg->phone_mac[0] = '\0';
    cfg->scan_timeout_s = 10.0;
    snprintf(cfg->rpmsg_ctrl_dev, sizeof(cfg->rpmsg_ctrl_dev), "/dev/rpmsg_ctrl0");
    snprintf(cfg->rpmsg_ept_name, sizeof(cfg->rpmsg_ept_name), "rpmsg-nfc-ble");
    snprintf(cfg->rpmsg_addr, sizeof(cfg->rpmsg_addr), "30");
}

static char *trim(char *s)
{
    char *end;

    while (isspace((unsigned char)*s))
        s++;
    if (*s == '\0')
        return s;
    end = s + strlen(s) - 1;
    while (end > s && isspace((unsigned char)*end))
        *end-- = '\0';
    return s;
}

static void load_config(const char *path, config_t *cfg)
{
    FILE *f;
    char line[256];

    set_default_config(cfg);

    f = fopen(path, "r");
    if (!f) {
        log_msg("config file %s not found, using defaults", path);
        return;
    }

    while (fgets(line, sizeof(line), f)) {
        char *trimmed = trim(line);
        char *eq, *key, *value;

        if (trimmed[0] == '\0' || trimmed[0] == '#')
            continue;

        eq = strchr(trimmed, '=');
        if (!eq)
            continue;
        *eq = '\0';
        key = trim(trimmed);
        value = trim(eq + 1);

        if (strcmp(key, "PHONE_MAC") == 0)
            snprintf(cfg->phone_mac, sizeof(cfg->phone_mac), "%s", value);
        else if (strcmp(key, "BLE_SCAN_TIMEOUT_S") == 0)
            cfg->scan_timeout_s = atof(value);
        else if (strcmp(key, "RPMSG_CTRL_DEV") == 0)
            snprintf(cfg->rpmsg_ctrl_dev, sizeof(cfg->rpmsg_ctrl_dev), "%s", value);
        else if (strcmp(key, "RPMSG_ENDPOINT_NAME") == 0)
            snprintf(cfg->rpmsg_ept_name, sizeof(cfg->rpmsg_ept_name), "%s", value);
        else if (strcmp(key, "RPMSG_ADDR") == 0)
            snprintf(cfg->rpmsg_addr, sizeof(cfg->rpmsg_addr), "%s", value);
    }

    fclose(f);
}

/* ---- RPMsg endpoint setup ----
 *
 * rpmsg_create_ept (from the ST rpmsg-tools package) issues the
 * RPMSG_CREATE_EPT_IOCTL on /dev/rpmsg_ctrl<x>, which sets both the src and
 * dst addresses of the new endpoint to the single address given on its
 * command line. That causes a new /dev/rpmsg<x> node to appear, which is
 * the char device this daemon reads/writes. The M4 firmware must bind its
 * own endpoint to that *same* address - it is not a local/remote pair.
 */

static int is_rpmsg_msg_node(const char *name)
{
    const char *p = name + 5;

    if (strncmp(name, "rpmsg", 5) != 0)
        return 0;
    if (*p == '\0')
        return 0;
    for (; *p; p++) {
        if (!isdigit((unsigned char)*p))
            return 0;
    }
    return 1;
}

static int snapshot_rpmsg_nodes(char nodes[][64], int max_nodes)
{
    DIR *d;
    struct dirent *ent;
    int count = 0;

    d = opendir("/dev");
    if (!d)
        return 0;

    while (count < max_nodes && (ent = readdir(d)) != NULL) {
        if (is_rpmsg_msg_node(ent->d_name)) {
            snprintf(nodes[count], 64, "%s", ent->d_name);
            count++;
        }
    }
    closedir(d);
    return count;
}

static int node_in_list(const char *name, char nodes[][64], int count)
{
    int i;

    for (i = 0; i < count; i++) {
        if (strcmp(nodes[i], name) == 0)
            return 1;
    }
    return 0;
}

static int create_rpmsg_endpoint(const config_t *cfg, char *device_path, size_t device_path_len)
{
    char before[MAX_RPMSG_NODES][64];
    int before_count;
    pid_t pid;
    struct timespec deadline, now;

    before_count = snapshot_rpmsg_nodes(before, MAX_RPMSG_NODES);

    pid = fork();
    if (pid == 0) {
        execl(RPMSG_CREATE_EPT_BIN, RPMSG_CREATE_EPT_BIN,
              cfg->rpmsg_ctrl_dev, cfg->rpmsg_ept_name, cfg->rpmsg_addr, (char *)NULL);
        _exit(127);
    } else if (pid > 0) {
        int status;

        waitpid(pid, &status, 0);
        if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0)) {
            log_msg("rpmsg_create_ept did not exit cleanly (status=%d) - "
                     "endpoint device may already exist from a previous run, "
                     "continuing to look for it", status);
        }
    } else {
        log_msg("fork failed: %s", strerror(errno));
    }

    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += ENDPOINT_WAIT_TIMEOUT_S;

    for (;;) {
        DIR *d = opendir("/dev");
        struct dirent *ent;

        if (d) {
            while ((ent = readdir(d)) != NULL) {
                if (is_rpmsg_msg_node(ent->d_name) &&
                    !node_in_list(ent->d_name, before, before_count)) {
                    snprintf(device_path, device_path_len, "/dev/%s", ent->d_name);
                    closedir(d);
                    return 0;
                }
            }
            closedir(d);
        }

        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec > deadline.tv_sec ||
            (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec))
            break;

        usleep(ENDPOINT_POLL_INTERVAL_US);
    }

    return -1;
}

/* ---- BLE proximity scan via BlueZ over D-Bus (GDBus) ---- */

typedef struct {
    const char *target_mac_lower;
    gboolean found;
    gboolean timed_out;
    GMainLoop *loop;
} scan_ctx_t;

static void to_lower_copy(char *dst, const char *src, size_t n)
{
    size_t i = 0;

    for (; src[i] && i < n - 1; i++)
        dst[i] = (char)tolower((unsigned char)src[i]);
    dst[i] = '\0';
}

/* interfaces_and_props has D-Bus type a{sa{sv}} */
static gboolean interfaces_have_matching_device(GVariant *interfaces_and_props, const char *target_lower)
{
    GVariantIter iface_iter;
    const gchar *iface_name;
    GVariant *props;
    gboolean match = FALSE;

    g_variant_iter_init(&iface_iter, interfaces_and_props);
    while (g_variant_iter_loop(&iface_iter, "{&s@a{sv}}", &iface_name, &props)) {
        if (g_strcmp0(iface_name, "org.bluez.Device1") == 0) {
            GVariant *addr_variant = g_variant_lookup_value(props, "Address", G_VARIANT_TYPE_STRING);

            if (addr_variant) {
                char addr_lower[32];

                to_lower_copy(addr_lower, g_variant_get_string(addr_variant, NULL), sizeof(addr_lower));
                if (strcmp(addr_lower, target_lower) == 0)
                    match = TRUE;
                g_variant_unref(addr_variant);
            }
        }
    }
    return match;
}

static void on_interfaces_added(GDBusConnection *conn, const gchar *sender,
                                 const gchar *object_path, const gchar *interface_name,
                                 const gchar *signal_name, GVariant *parameters,
                                 gpointer user_data)
{
    scan_ctx_t *ctx = user_data;
    const gchar *path;
    GVariant *interfaces_and_props;

    (void)conn; (void)sender; (void)object_path; (void)interface_name; (void)signal_name;

    g_variant_get(parameters, "(&o@a{sa{sv}})", &path, &interfaces_and_props);
    if (interfaces_have_matching_device(interfaces_and_props, ctx->target_mac_lower)) {
        ctx->found = TRUE;
        g_main_loop_quit(ctx->loop);
    }
    g_variant_unref(interfaces_and_props);
}

static gboolean on_scan_timeout(gpointer user_data)
{
    scan_ctx_t *ctx = user_data;

    ctx->timed_out = TRUE;
    g_main_loop_quit(ctx->loop);
    return G_SOURCE_REMOVE;
}

static int ble_scan_for_phone(const config_t *cfg)
{
    GError *error = NULL;
    GDBusConnection *conn;
    char target_lower[32];
    scan_ctx_t ctx;
    guint sub_id;
    GVariant *managed;

    if (cfg->phone_mac[0] == '\0') {
        log_msg("PHONE_MAC is not configured, treating scan as AUTH_FAIL");
        return 0;
    }

    conn = g_bus_get_sync(G_BUS_TYPE_SYSTEM, NULL, &error);
    if (!conn) {
        log_msg("failed to connect to D-Bus system bus: %s", error->message);
        g_error_free(error);
        return 0;
    }

    to_lower_copy(target_lower, cfg->phone_mac, sizeof(target_lower));

    ctx.target_mac_lower = target_lower;
    ctx.found = FALSE;
    ctx.timed_out = FALSE;
    ctx.loop = g_main_loop_new(NULL, FALSE);

    sub_id = g_dbus_connection_signal_subscribe(
        conn, "org.bluez", "org.freedesktop.DBus.ObjectManager", "InterfacesAdded",
        NULL, NULL, G_DBUS_SIGNAL_FLAGS_NONE, on_interfaces_added, &ctx, NULL);

    /* Check devices BlueZ already knows about before waiting on new ones. */
    managed = g_dbus_connection_call_sync(
        conn, "org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects",
        NULL, G_VARIANT_TYPE("(a{oa{sa{sv}}})"), G_DBUS_CALL_FLAGS_NONE, -1, NULL, &error);
    if (managed) {
        GVariant *objects;
        GVariantIter obj_iter;
        const gchar *obj_path;
        GVariant *ifaces;

        g_variant_get(managed, "(@a{oa{sa{sv}}})", &objects);
        g_variant_iter_init(&obj_iter, objects);
        while (!ctx.found && g_variant_iter_loop(&obj_iter, "{&o@a{sa{sv}}}", &obj_path, &ifaces)) {
            if (interfaces_have_matching_device(ifaces, target_lower))
                ctx.found = TRUE;
        }
        g_variant_unref(objects);
        g_variant_unref(managed);
    } else {
        log_msg("GetManagedObjects failed: %s", error->message);
        g_clear_error(&error);
    }

    if (!ctx.found) {
        GVariant *ret;
        guint timeout_id;

        ret = g_dbus_connection_call_sync(
            conn, "org.bluez", "/org/bluez/hci0", "org.bluez.Adapter1", "StartDiscovery",
            NULL, NULL, G_DBUS_CALL_FLAGS_NONE, -1, NULL, &error);
        if (ret) {
            g_variant_unref(ret);
        } else {
            log_msg("StartDiscovery failed: %s", error->message);
            g_clear_error(&error);
        }

        timeout_id = g_timeout_add((guint)(cfg->scan_timeout_s * 1000), on_scan_timeout, &ctx);

        g_main_loop_run(ctx.loop);

        if (!ctx.timed_out)
            g_source_remove(timeout_id);

        ret = g_dbus_connection_call_sync(
            conn, "org.bluez", "/org/bluez/hci0", "org.bluez.Adapter1", "StopDiscovery",
            NULL, NULL, G_DBUS_CALL_FLAGS_NONE, -1, NULL, &error);
        if (ret) {
            g_variant_unref(ret);
        } else {
            log_msg("StopDiscovery failed: %s", error->message);
            g_clear_error(&error);
        }
    }

    g_dbus_connection_signal_unsubscribe(conn, sub_id);
    g_main_loop_unref(ctx.loop);
    g_object_unref(conn);

    return ctx.found ? 1 : 0;
}

/* ---- main loop ---- */

int main(void)
{
    config_t cfg;
    char device_path[128];
    int fd;
    char buf[512];
    size_t buf_len = 0;

    log_open();
    load_config(CONFIG_PATH, &cfg);
    log_msg("starting, phone_mac=%s scan_timeout_s=%.1f rpmsg_addr=%s",
            cfg.phone_mac, cfg.scan_timeout_s, cfg.rpmsg_addr);

    if (create_rpmsg_endpoint(&cfg, device_path, sizeof(device_path)) != 0) {
        log_msg("no new /dev/rpmsg<x> device appeared after creating endpoint, exiting");
        return 1;
    }
    log_msg("rpmsg endpoint ready at %s", device_path);

    fd = open(device_path, O_RDWR);
    if (fd < 0) {
        log_msg("failed to open %s: %s", device_path, strerror(errno));
        return 1;
    }

    for (;;) {
        ssize_t n;
        char *line_start, *nl;
        size_t remaining;

        n = read(fd, buf + buf_len, sizeof(buf) - buf_len - 1);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            log_msg("read failed: %s", strerror(errno));
            break;
        }
        if (n == 0)
            continue;

        buf_len += (size_t)n;
        buf[buf_len] = '\0';

        line_start = buf;
        while ((nl = memchr(line_start, '\n', buf_len - (size_t)(line_start - buf))) != NULL) {
            char *line = line_start;
            size_t linelen;

            *nl = '\0';
            linelen = strlen(line);
            if (linelen > 0 && line[linelen - 1] == '\r')
                line[--linelen] = '\0';

            if (strncmp(line, "NFC:", 4) == 0) {
                const char *uid = line + 4;
                int present;
                const char *reply;

                log_msg("NFC scan received, uid=%s - starting BLE proximity check", uid);
                present = ble_scan_for_phone(&cfg);
                reply = present ? "AUTH_OK\n" : "AUTH_FAIL\n";
                if (write(fd, reply, strlen(reply)) < 0)
                    log_msg("write failed: %s", strerror(errno));
                log_msg("uid=%s -> %s", uid, present ? "AUTH_OK" : "AUTH_FAIL");
            } else if (linelen > 0) {
                log_msg("ignoring unrecognized message: %s", line);
            }

            line_start = nl + 1;
        }

        remaining = buf_len - (size_t)(line_start - buf);
        memmove(buf, line_start, remaining);
        buf_len = remaining;

        if (buf_len >= sizeof(buf) - 1) {
            log_msg("no newline seen in %zu bytes, dropping buffered data", buf_len);
            buf_len = 0;
        }
    }

    close(fd);
    return 0;
}
