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
#define PAIRS_CONFIG_PATH "/etc/nfc-ble-pairs.conf"
#define LOG_PATH "/var/log/nfc-ble-authd.log"
#define RPMSG_CREATE_EPT_BIN "/usr/bin/rpmsg_create_ept"
#define ENDPOINT_WAIT_TIMEOUT_S 5
#define ENDPOINT_POLL_INTERVAL_US 200000
#define MAX_RPMSG_NODES 32
#define MAX_PAIRS 32
/* Every configured/enrolled phone gets its own continuously-updated RSSI
 * sample history (see "BLE background scanning" below) - capped purely
 * as a fixed-size array bound, not a real expected count. */
#define MAX_TRACKED_PHONES 32
/* Ring buffer size per tracked phone. At a plausible advertisement rate
 * this comfortably covers several times the default RSSI_WINDOW_S of
 * live samples, so the window computation never runs out of room before
 * old samples age out on their own. */
#define MAX_RSSI_SAMPLES 24

typedef struct {
    char phone_mac[32];
    char rpmsg_ctrl_dev[64];
    char rpmsg_ept_name[64];
    char rpmsg_addr[16];
    /* Minimum acceptable BLE signal strength (dBm) for the configured
     * phone to count as "in range". BLE RSSI values are negative; closer
     * to 0 means a stronger/closer signal (e.g. -40 is close, -90 is far
     * or weak). Anything weaker than this threshold, or any device with
     * no live RSSI reading at all, is treated as "not present" - see the
     * fail-closed logic in check_phone_in_range() below. */
    int rssi_threshold_dbm;
    /* How far back (in seconds) to look when averaging a tracked phone's
     * RSSI samples for an on-demand check - see "BLE background
     * scanning" below. Too short risks not having enough samples if
     * advertisements arrive slowly; too long means someone who's walked
     * away still reads as "in range" for uncomfortably long. */
    double rssi_window_s;
} config_t;

/* One entry in the optional NFC-UID -> phone-MAC pairing table (see
 * load_pairs()/lookup_mac_for_uid() below). This is what lets different
 * NFC tags each require their own specific phone to be nearby, instead of
 * every tag checking against one single hardcoded phone. */
typedef struct {
    char uid[64];
    char mac[32];
} uid_pair_t;

static FILE *log_fp;

/* Opens the daemon's private log file for line-buffered appending, falling
 * back to stderr if that fails (e.g. permissions) so log_msg() always has
 * somewhere to write. */
static void log_open(void)
{
    log_fp = fopen(LOG_PATH, "a");
    if (!log_fp)
        log_fp = stderr;
    setvbuf(log_fp, NULL, _IOLBF, 0);
}

/* Writes one timestamped line to the log - the only logging facility this
 * daemon uses (see the comment on LOG_PATH's rationale vs. dmesg/syslog).
 * printf-style; every call site in this file supplies its own message. */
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

/* Populates cfg with hardcoded defaults. Called first by load_config()
 * before it tries to parse the config file, so any key missing from the
 * file - or the file being absent entirely - still leaves cfg fully and
 * safely populated rather than full of garbage/uninitialized values. */
static void set_default_config(config_t *cfg)
{
    cfg->phone_mac[0] = '\0';
    snprintf(cfg->rpmsg_ctrl_dev, sizeof(cfg->rpmsg_ctrl_dev), "/dev/rpmsg_ctrl0");
    snprintf(cfg->rpmsg_ept_name, sizeof(cfg->rpmsg_ept_name), "rpmsg-nfc-ble");
    snprintf(cfg->rpmsg_addr, sizeof(cfg->rpmsg_addr), "30");
    /* -60 dBm is a rough "same room" default - tune per dongle/phone/
     * environment via RSSI_THRESHOLD_DBM before relying on it. */
    cfg->rssi_threshold_dbm = -60;
    cfg->rssi_window_s = 20.0;
}

/* Strips leading/trailing whitespace from s in place and returns a pointer
 * to the trimmed start (the original buffer is reused, nothing is
 * copied). Shared by both load_config() and load_pairs() below, since
 * both parse the same simple "key=value, '#' comments" text format. */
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

/* Parses PATH (nfc-ble-authd.conf) into cfg, one "KEY=value" line at a
 * time, starting from set_default_config()'s defaults so unrecognized or
 * missing keys simply keep their default value. If the file itself can't
 * be opened, logs that and returns with cfg left at pure defaults - this
 * is treated as a recoverable condition, not a fatal error, since a fresh
 * install with no config file yet should still run (in single-phone mode
 * with an empty PHONE_MAC, which check_phone_in_range() then treats as an
 * automatic AUTH_FAIL until configured). */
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
        else if (strcmp(key, "RPMSG_CTRL_DEV") == 0)
            snprintf(cfg->rpmsg_ctrl_dev, sizeof(cfg->rpmsg_ctrl_dev), "%s", value);
        else if (strcmp(key, "RPMSG_ENDPOINT_NAME") == 0)
            snprintf(cfg->rpmsg_ept_name, sizeof(cfg->rpmsg_ept_name), "%s", value);
        else if (strcmp(key, "RPMSG_ADDR") == 0)
            snprintf(cfg->rpmsg_addr, sizeof(cfg->rpmsg_addr), "%s", value);
        else if (strcmp(key, "RSSI_THRESHOLD_DBM") == 0)
            cfg->rssi_threshold_dbm = atoi(value);
        else if (strcmp(key, "RSSI_WINDOW_S") == 0)
            cfg->rssi_window_s = atof(value);
    }

    fclose(f);
}

/* ---- NFC UID -> phone MAC pairing table ----
 *
 * Why this exists: without it, every NFC tag that gets tapped is checked
 * against the same single PHONE_MAC from nfc-ble-authd.conf. That means
 * "two-factor" only really proves "someone tapped a valid-looking tag AND
 * the one configured phone is somewhere in range" - it does NOT prove the
 * tag and the phone belong to the same person. Two different people could
 * pass as long as one has any tag and the other's phone is nearby.
 *
 * This table fixes that by binding each individual tag's UID to a specific
 * phone's MAC address, so tag #1 only succeeds if phone #1 is close by,
 * tag #2 only succeeds if phone #2 is close by, etc.
 *
 * File format (one pair per line, '#' for comments, same style as
 * nfc-ble-authd.conf):
 *   <NFC_UID>=<PHONE_MAC>
 * e.g.
 *   04A1B2C3=AA:BB:CC:DD:EE:FF
 *
 * This is intentionally a plain hand-edited file rather than a database or
 * an enrollment tool - see PROTOCOL.md/commit history for why. If the file
 * is entirely absent, the daemon falls back to single-device mode (every
 * tag checked against PHONE_MAC) so existing single-phone demo setups keep
 * working unchanged. If the file DOES exist, an untracked UID is treated
 * as AUTH_FAIL rather than silently falling back to PHONE_MAC - once
 * you've opted into per-tag enrollment, an unenrolled tag must not
 * authenticate against whatever phone happens to be nearby.
 */

/* Parses PAIRS_CONFIG_PATH into the pairs[] array, capped at max_pairs
 * entries. Returns the number of pairs loaded, or -1 if the file doesn't
 * exist at all (the caller uses that -1, vs. a plain 0, to distinguish
 * "no pairing file present, use single-device fallback" from "file present
 * but empty, so treat every tag as unenrolled"). */
static int load_pairs(const char *path, uid_pair_t pairs[], int max_pairs)
{
    FILE *f;
    char line[128];
    int count = 0;

    f = fopen(path, "r");
    if (!f)
        return -1;

    while (count < max_pairs && fgets(line, sizeof(line), f)) {
        char *trimmed = trim(line);
        char *eq;

        if (trimmed[0] == '\0' || trimmed[0] == '#')
            continue;

        eq = strchr(trimmed, '=');
        if (!eq)
            continue;
        *eq = '\0';
        snprintf(pairs[count].uid, sizeof(pairs[count].uid), "%s", trim(trimmed));
        snprintf(pairs[count].mac, sizeof(pairs[count].mac), "%s", trim(eq + 1));
        count++;
    }

    fclose(f);
    return count;
}

/* Simple linear scan - the table is small (MAX_PAIRS = 32) and this only
 * runs once per NFC tap, so there's no need for anything fancier than a
 * plain loop. Returns a pointer into the caller-owned pairs[] array (valid
 * as long as pairs[] itself is still in scope), or NULL if this UID was
 * never enrolled. */
static const char *lookup_mac_for_uid(const char *uid, uid_pair_t pairs[], int count)
{
    int i;

    for (i = 0; i < count; i++) {
        if (strcmp(pairs[i].uid, uid) == 0)
            return pairs[i].mac;
    }
    return NULL;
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

/* True if name looks like a kernel-created RPMsg message device node -
 * "rpmsg" followed by one or more digits (rpmsg0, rpmsg1, ...). This
 * distinguishes those from rpmsg_ctrl0 (the control device we write the
 * create-endpoint ioctl to, not a message channel itself) and any other
 * unrelated /dev entries encountered while scanning the directory. */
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

/* Records every current rpmsg<N> device name under /dev into nodes[].
 * create_rpmsg_endpoint() calls this both before and after triggering
 * endpoint creation, so it can diff the two snapshots and identify
 * exactly which node is the newly-created one - there's no other way to
 * know which /dev/rpmsg<N> path rpmsg_create_ept just produced, since the
 * kernel picks the number itself. */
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

/* True if name appears in the given nodes[] snapshot. Used by
 * create_rpmsg_endpoint()'s post-creation scan to skip nodes that already
 * existed beforehand, leaving only the genuinely new one. */
static int node_in_list(const char *name, char nodes[][64], int count)
{
    int i;

    for (i = 0; i < count; i++) {
        if (strcmp(nodes[i], name) == 0)
            return 1;
    }
    return 0;
}

/* Runs rpmsg_create_ept (see the section comment above) to create the
 * RPMsg endpoint towards the M4, then polls /dev for up to
 * ENDPOINT_WAIT_TIMEOUT_S until the resulting new /dev/rpmsg<N> node
 * appears, writing its path into device_path. Returns 0 on success, -1 if
 * no new node shows up in time. A non-zero exit from rpmsg_create_ept
 * itself is logged but not treated as fatal here - the endpoint may
 * already exist from a previous run of this daemon, so we still go on to
 * look for the node rather than giving up immediately. */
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

/* ---- BLE background scanning via BlueZ over D-Bus (GDBus) ----
 *
 * Earlier versions of this daemon started/stopped BlueZ discovery fresh
 * on every single NFC tap, waiting up to scan_timeout_s for enough
 * samples to arrive from scratch each time. That's slow (StartDiscovery
 * has real ramp-up latency, paid on every tap) and inconsistent (each tap
 * only ever sees whatever few samples land in its own narrow window).
 *
 * Instead, discovery is started ONCE at daemon startup (see
 * ble_background_scan_init(), called from main()) and left running for
 * the daemon's entire lifetime. Every configured/enrolled phone gets a
 * small sliding-window history of recent (timestamp, RSSI) samples,
 * continuously updated in the background by the same InterfacesAdded/
 * PropertiesChanged signals as before - just no longer tied to any one
 * NFC tap. An actual auth check (check_phone_in_range()) then becomes an
 * instant lookup: average whatever's in that phone's recent window right
 * now, no D-Bus calls or waiting involved at check time at all.
 */

/* Copies src into dst lowercased, truncating to fit n bytes (dst is
 * always left null-terminated). MAC addresses can be written in either
 * case by whoever edits the config/pairing files, so every comparison in
 * the BLE scan logic normalizes to lowercase first via this function
 * before using strcmp(). */
static void to_lower_copy(char *dst, const char *src, size_t n)
{
    size_t i = 0;

    for (; src[i] && i < n - 1; i++)
        dst[i] = (char)tolower((unsigned char)src[i]);
    dst[i] = '\0';
}

/* Why this function exists: BlueZ assigns each Bluetooth device a D-Bus
 * object path it derives directly from the device's MAC address, always
 * in the form:
 *     <adapter object path>/dev_<MAC, uppercase, ':' replaced by '_'>
 * e.g. phone MAC "aa:bb:cc:dd:ee:ff" on adapter hci0 becomes
 *     /org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF
 *
 * Because that mapping is deterministic, each tracked phone's object path
 * is precomputed once at startup (track_phone() below) and used to match
 * incoming PropertiesChanged signals back to the right phone, without
 * needing a per-signal address lookup.
 *
 * The hardcoded "hci0" mirrors the existing hardcoded adapter path already
 * used for StartDiscovery/StopDiscovery further down in this file - if
 * this board ever has more than one Bluetooth adapter, both would need to
 * become configurable together.
 */
static void build_device_object_path(const char *mac, char *out, size_t out_len)
{
    char mac_upper[32];
    size_t i;

    /* BlueZ paths use uppercase hex for the MAC, so normalize case first
     * regardless of how the user typed PHONE_MAC/the pairing table. */
    for (i = 0; mac[i] && i < sizeof(mac_upper) - 1; i++)
        mac_upper[i] = (char)toupper((unsigned char)mac[i]);
    mac_upper[i] = '\0';

    /* Then swap ':' for '_', since D-Bus object paths can't contain ':'. */
    for (i = 0; mac_upper[i]; i++) {
        if (mac_upper[i] == ':')
            mac_upper[i] = '_';
    }

    snprintf(out, out_len, "/org/bluez/hci0/dev_%s", mac_upper);
}

/* One RSSI reading, timestamped with g_get_monotonic_time() (microseconds
 * since some unspecified starting point - not wall-clock time, but
 * perfectly fine for measuring "how long ago was this sample" deltas). */
typedef struct {
    gint64 mono_us;
    gint16 rssi;
} rssi_sample_t;

/* One tracked phone's continuously-updated state - one of these exists
 * for every distinct MAC in PHONE_MAC or the pairing table, populated
 * once at startup and updated for as long as the daemon runs. samples[]
 * is a simple ring buffer; old entries are just overwritten once it
 * fills up rather than explicitly pruned - compute_windowed_average()
 * below is what actually filters by age at read time. */
typedef struct {
    char mac_lower[32];
    char object_path[64];
    rssi_sample_t samples[MAX_RSSI_SAMPLES];
    int count;
    int next;
} tracked_phone_t;

static tracked_phone_t g_tracked[MAX_TRACKED_PHONES];
static int g_tracked_count;
static GDBusConnection *g_conn;

/* GDBus only ever invokes signal callbacks (g_on_interfaces_added(),
 * g_on_properties_changed() below) while something is actively running
 * the GLib main loop for the connection's context. main()'s own loop is a
 * plain blocking read() on the RPMsg device, which does not pump GLib's
 * main loop at all - so a dedicated thread (see ble_background_scan_init())
 * runs g_main_loop_run() continuously, purely to keep D-Bus signal
 * dispatch alive in the background. That thread and the main RPMsg-reading
 * thread both touch g_tracked[]'s contents (samples/count/next), so this
 * mutex protects it - g_tracked_count and each entry's mac_lower/
 * object_path are only ever written during single-threaded startup
 * (track_phone(), before the thread exists) and are read-only afterward,
 * so they don't strictly need it, but every access is still done under
 * the lock for simplicity and to avoid relying on that distinction. */
static GMutex g_tracked_mutex;

/* The GMainLoop the background thread below runs, and the thread
 * function itself - its only job is to keep GDBus signal dispatch alive
 * for the rest of the daemon's life (see ble_background_scan_init(),
 * which creates the loop and spawns this thread once discovery starts).
 * Nothing else ever calls g_main_loop_quit() on it - it runs until the
 * process exits. */
static GMainLoop *g_scan_loop;

static gpointer ble_scan_thread_func(gpointer user_data)
{
    GMainLoop *loop = user_data;

    g_main_loop_run(loop);
    return NULL;
}

/* Callers must hold g_tracked_mutex - see find_tracked_phone() and
 * find_tracked_phone_by_path() below, which are the only callers. */
static tracked_phone_t *find_tracked_phone_locked(const char *mac_lower)
{
    int i;

    for (i = 0; i < g_tracked_count; i++) {
        if (strcmp(g_tracked[i].mac_lower, mac_lower) == 0)
            return &g_tracked[i];
    }
    return NULL;
}

static tracked_phone_t *find_tracked_phone(const char *mac_lower)
{
    tracked_phone_t *tp;

    g_mutex_lock(&g_tracked_mutex);
    tp = find_tracked_phone_locked(mac_lower);
    g_mutex_unlock(&g_tracked_mutex);
    return tp;
}

static tracked_phone_t *find_tracked_phone_by_path(const char *object_path)
{
    int i;
    tracked_phone_t *tp = NULL;

    g_mutex_lock(&g_tracked_mutex);
    for (i = 0; i < g_tracked_count; i++) {
        if (strcmp(g_tracked[i].object_path, object_path) == 0) {
            tp = &g_tracked[i];
            break;
        }
    }
    g_mutex_unlock(&g_tracked_mutex);
    return tp;
}

/* Registers mac for background tracking if it isn't already (e.g. the
 * same phone enrolled under two different tags in the pairing table) -
 * called only during ble_background_scan_init() at startup, never once
 * the daemon is running, so g_tracked[]/g_tracked_count don't need any
 * locking (single-threaded, and the set of tracked phones is fixed for
 * the daemon's whole lifetime after this). */
static void track_phone(const char *mac)
{
    char mac_lower[32];
    tracked_phone_t *tp;

    if (!mac || mac[0] == '\0')
        return;

    to_lower_copy(mac_lower, mac, sizeof(mac_lower));
    if (find_tracked_phone(mac_lower))
        return;

    if (g_tracked_count >= MAX_TRACKED_PHONES) {
        log_msg("MAX_TRACKED_PHONES (%d) reached, not tracking %s", MAX_TRACKED_PHONES, mac_lower);
        return;
    }

    tp = &g_tracked[g_tracked_count++];
    memset(tp, 0, sizeof(*tp));
    snprintf(tp->mac_lower, sizeof(tp->mac_lower), "%s", mac_lower);
    build_device_object_path(mac, tp->object_path, sizeof(tp->object_path));
}

/* Appends one sample to tp's ring buffer, overwriting the oldest entry
 * once it's full. Locked because this runs on the background D-Bus
 * dispatch thread (see ble_background_scan_init()) while the main thread
 * may concurrently be reading the same tp's samples via
 * compute_windowed_average(). */
static void record_rssi_sample(tracked_phone_t *tp, gint16 rssi)
{
    g_mutex_lock(&g_tracked_mutex);
    tp->samples[tp->next].mono_us = g_get_monotonic_time();
    tp->samples[tp->next].rssi = rssi;
    tp->next = (tp->next + 1) % MAX_RSSI_SAMPLES;
    if (tp->count < MAX_RSSI_SAMPLES)
        tp->count++;
    g_mutex_unlock(&g_tracked_mutex);
}

/* Averages only the samples in tp's ring buffer that are within the last
 * window_s seconds of "now" - this is the sliding-window part: someone
 * who was in range a while ago but has since walked away naturally ages
 * out of the average within window_s, rather than an old strong reading
 * lingering forever. Writes how many samples were actually within the
 * window into *out_count (0 if none - the fail-closed case, handled by
 * the caller) and returns their average (meaningless if *out_count is
 * 0, callers must check that first). Locked for the same reason as
 * record_rssi_sample() - runs on the main thread while the background
 * D-Bus dispatch thread may concurrently be writing new samples into the
 * same tp. */
static int compute_windowed_average(tracked_phone_t *tp, double window_s, int *out_count)
{
    gint64 now = g_get_monotonic_time();
    gint64 window_us = (gint64)(window_s * 1000000.0);
    int sum = 0;
    int count = 0;
    int i;

    g_mutex_lock(&g_tracked_mutex);
    for (i = 0; i < tp->count; i++) {
        if (now - tp->samples[i].mono_us <= window_us) {
            sum += tp->samples[i].rssi;
            count++;
        }
    }
    g_mutex_unlock(&g_tracked_mutex);

    *out_count = count;
    return count > 0 ? sum / count : 0;
}

/* If addr_lower belongs to a tracked phone and props has a live RSSI
 * value, records a sample for it. Shared by the initial GetManagedObjects
 * pass and the InterfacesAdded handler below - both hand us a device's
 * full property dict and need the same "is this one of ours, and does it
 * have RSSI right now" check. */
static void maybe_record_sample_for_address(const char *addr_lower, GVariant *props)
{
    tracked_phone_t *tp = find_tracked_phone(addr_lower);
    GVariant *rssi_variant;

    if (!tp)
        return;

    rssi_variant = g_variant_lookup_value(props, "RSSI", G_VARIANT_TYPE_INT16);
    if (rssi_variant) {
        gint16 rssi = g_variant_get_int16(rssi_variant);

        record_rssi_sample(tp, rssi);
        log_msg("BLE device %s: rssi=%d dBm (background sample)", tp->mac_lower, rssi);
        g_variant_unref(rssi_variant);
    }
    /* else: no RSSI property yet for this device - nothing to record;
     * this is normal and not logged, since it happens routinely for
     * devices BlueZ has just started tracking. */
}

/* interfaces_and_props has D-Bus type a{sa{sv}} - it's a dict of
 * "interface name" -> "dict of that interface's properties", for one
 * BlueZ D-Bus object (one Bluetooth device). Used both for the initial
 * GetManagedObjects snapshot at startup and for each InterfacesAdded
 * signal afterward - walks every interface looking for
 * org.bluez.Device1, and if its address matches a tracked phone, records
 * whatever RSSI it currently has. */
static void scan_interfaces_and_props(GVariant *interfaces_and_props)
{
    GVariantIter iface_iter;
    const gchar *iface_name;
    GVariant *props;

    g_variant_iter_init(&iface_iter, interfaces_and_props);
    while (g_variant_iter_loop(&iface_iter, "{&s@a{sv}}", &iface_name, &props)) {
        if (g_strcmp0(iface_name, "org.bluez.Device1") == 0) {
            GVariant *addr_variant = g_variant_lookup_value(props, "Address", G_VARIANT_TYPE_STRING);

            if (addr_variant) {
                char addr_lower[32];

                to_lower_copy(addr_lower, g_variant_get_string(addr_variant, NULL), sizeof(addr_lower));
                maybe_record_sample_for_address(addr_lower, props);
                g_variant_unref(addr_variant);
            }
        }
    }
}

/* GDBus signal callback for org.freedesktop.DBus.ObjectManager's
 * InterfacesAdded, fired by BlueZ the first time it ever creates a given
 * device's D-Bus object. Runs for the daemon's whole lifetime (see
 * ble_background_scan_init()), not per-tap - just records a sample if the
 * new device happens to be one we're tracking. */
static void g_on_interfaces_added(GDBusConnection *conn, const gchar *sender,
                                   const gchar *object_path, const gchar *interface_name,
                                   const gchar *signal_name, GVariant *parameters,
                                   gpointer user_data)
{
    const gchar *path;
    GVariant *interfaces_and_props;

    (void)conn; (void)sender; (void)object_path; (void)interface_name; (void)signal_name; (void)user_data;

    g_variant_get(parameters, "(&o@a{sa{sv}})", &path, &interfaces_and_props);
    scan_interfaces_and_props(interfaces_and_props);
    g_variant_unref(interfaces_and_props);
}

/* GDBus signal callback for PropertiesChanged, subscribed with no
 * object_path filter (see ble_background_scan_init()) so it fires for
 * every BlueZ device, not just tracked ones - object_path here is what
 * tells us which device this update is actually about, matched against
 * each tracked phone's precomputed path from track_phone(). This is the
 * main path RSSI updates arrive on for a phone BlueZ already knew about
 * before this particular update (the common case for anything seen more
 * than once), as opposed to InterfacesAdded above, which only fires the
 * first time a device's object is created. */
static void g_on_properties_changed(GDBusConnection *conn, const gchar *sender,
                                     const gchar *object_path, const gchar *interface_name,
                                     const gchar *signal_name, GVariant *parameters,
                                     gpointer user_data)
{
    const gchar *changed_iface;
    GVariant *changed_props;
    GVariant *invalidated;
    GVariant *rssi_variant;
    tracked_phone_t *tp;

    (void)conn; (void)sender; (void)interface_name; (void)signal_name; (void)user_data;

    tp = find_tracked_phone_by_path(object_path);
    if (!tp)
        return;

    /* PropertiesChanged parameters are (interface_name, changed_properties,
     * invalidated_property_names). We only care about changed_properties;
     * invalidated is captured (as @as, an array of strings) purely so it
     * can be unreffed - g_variant_get()'s format string has to account for
     * every field in the tuple, it can't partially destructure. */
    g_variant_get(parameters, "(&s@a{sv}@as)", &changed_iface, &changed_props, &invalidated);

    rssi_variant = g_variant_lookup_value(changed_props, "RSSI", G_VARIANT_TYPE_INT16);
    if (rssi_variant) {
        gint16 rssi = g_variant_get_int16(rssi_variant);

        record_rssi_sample(tp, rssi);
        log_msg("BLE device %s: rssi=%d dBm (background sample)", tp->mac_lower, rssi);
        g_variant_unref(rssi_variant);
    }
    /* else: this particular property update wasn't an RSSI change (could
     * be e.g. Connected or ServicesResolved changing) - nothing to do. */

    g_variant_unref(changed_props);
    g_variant_unref(invalidated);
}

/* Called once from main(), before create_rpmsg_endpoint() so the
 * warm-up time that takes (up to ENDPOINT_WAIT_TIMEOUT_S) also counts
 * toward background BLE sample collection "for free". Registers every
 * configured/enrolled phone for tracking, connects to D-Bus, subscribes
 * to both signal types for the daemon's entire lifetime, seeds initial
 * state from whatever BlueZ already knows about, and starts discovery
 * once - never stopped again during normal operation. */
static void ble_background_scan_init(const config_t *cfg, uid_pair_t pairs[], int pairs_count)
{
    GError *error = NULL;
    GVariant *managed;
    GVariant *ret;
    int i;

    if (pairs_count > 0) {
        for (i = 0; i < pairs_count; i++)
            track_phone(pairs[i].mac);
    } else {
        track_phone(cfg->phone_mac);
    }

    if (g_tracked_count == 0) {
        log_msg("no phone MAC(s) configured yet - BLE background scanning has nothing to track");
        return;
    }

    g_conn = g_bus_get_sync(G_BUS_TYPE_SYSTEM, NULL, &error);
    if (!g_conn) {
        log_msg("failed to connect to D-Bus system bus: %s", error->message);
        g_error_free(error);
        return;
    }

    g_dbus_connection_signal_subscribe(
        g_conn, "org.bluez", "org.freedesktop.DBus.ObjectManager", "InterfacesAdded",
        NULL, NULL, G_DBUS_SIGNAL_FLAGS_NONE, g_on_interfaces_added, NULL, NULL);

    /* No object_path filter here (unlike the old per-scan design) - this
     * fires for every device's property changes, filtered by path
     * ourselves in the handler, since PropertiesChanged's payload doesn't
     * include the device's address, only its object path (passed
     * separately to the callback). */
    g_dbus_connection_signal_subscribe(
        g_conn, "org.bluez", "org.freedesktop.DBus.Properties", "PropertiesChanged",
        NULL, "org.bluez.Device1", G_DBUS_SIGNAL_FLAGS_NONE, g_on_properties_changed, NULL, NULL);

    /* Seed initial state from whatever BlueZ already knows about - a
     * tracked phone that was already bonded/seen before this daemon
     * started may already have a cached RSSI reading available
     * immediately, instead of waiting for the first fresh signal. */
    managed = g_dbus_connection_call_sync(
        g_conn, "org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects",
        NULL, G_VARIANT_TYPE("(a{oa{sa{sv}}})"), G_DBUS_CALL_FLAGS_NONE, -1, NULL, &error);
    if (managed) {
        GVariant *objects;
        GVariantIter obj_iter;
        const gchar *obj_path;
        GVariant *ifaces;

        g_variant_get(managed, "(@a{oa{sa{sv}}})", &objects);
        g_variant_iter_init(&obj_iter, objects);
        while (g_variant_iter_loop(&obj_iter, "{&o@a{sa{sv}}}", &obj_path, &ifaces))
            scan_interfaces_and_props(ifaces);
        g_variant_unref(objects);
        g_variant_unref(managed);
    } else {
        log_msg("GetManagedObjects failed: %s", error->message);
        g_clear_error(&error);
    }

    ret = g_dbus_connection_call_sync(
        g_conn, "org.bluez", "/org/bluez/hci0", "org.bluez.Adapter1", "StartDiscovery",
        NULL, NULL, G_DBUS_CALL_FLAGS_NONE, -1, NULL, &error);
    if (ret) {
        g_variant_unref(ret);
    } else {
        log_msg("StartDiscovery failed: %s - background BLE scanning may not be active", error->message);
        g_clear_error(&error);
    }

    /* The signal subscriptions above only ever get their callbacks
     * invoked while something is running the GLib main loop for this
     * connection - main()'s own loop is a plain blocking read() on the
     * RPMsg device, which does not do that. This dedicated thread's only
     * job is to keep that main loop running for the rest of the daemon's
     * life, so InterfacesAdded/PropertiesChanged actually get dispatched
     * in the background instead of sitting unprocessed forever. */
    g_scan_loop = g_main_loop_new(NULL, FALSE);
    g_thread_new("ble-scan", ble_scan_thread_func, g_scan_loop);

    log_msg("BLE background scanning started for %d phone(s)", g_tracked_count);
}

/* The actual per-tap proximity check, called from main()'s NFC message
 * handling. Unlike the old ble_scan_for_phone(), this makes no D-Bus
 * calls and does no waiting at all - it's a lookup against whatever
 * ble_background_scan_init()'s signal handlers have already collected in
 * the background, averaged over the last cfg->rssi_window_s seconds (see
 * compute_windowed_average()). phone_mac is resolved by the caller from
 * either the pairing table or the single global PHONE_MAC - see the
 * pairing-table lookup in main(). */
static int check_phone_in_range(const config_t *cfg, const char *phone_mac)
{
    char target_lower[32];
    tracked_phone_t *tp;
    int count;
    int avg;

    if (!phone_mac || phone_mac[0] == '\0') {
        log_msg("no phone MAC to check (unconfigured or unenrolled tag), treating scan as AUTH_FAIL");
        return 0;
    }

    to_lower_copy(target_lower, phone_mac, sizeof(target_lower));
    tp = find_tracked_phone(target_lower);
    if (!tp) {
        /* Shouldn't normally happen - every configured/enrolled phone is
         * registered by ble_background_scan_init() at startup - but fail
         * closed rather than crash if it somehow isn't (e.g. config
         * changed without restarting the daemon). */
        log_msg("BLE device %s: not tracked (background scan was never set up for it) -> AUTH_FAIL",
                target_lower);
        return 0;
    }

    avg = compute_windowed_average(tp, cfg->rssi_window_s, &count);

    log_msg("BLE device %s: %d sample(s) in the last %.0fs, avg=%d dBm threshold=%d dBm -> %s",
            target_lower, count, cfg->rssi_window_s, avg, cfg->rssi_threshold_dbm,
            (count > 0 && avg >= cfg->rssi_threshold_dbm) ? "in range" : "too far/no data");

    /* count == 0 (no samples at all within the window) is the
     * fail-closed case - same principle as before: no data means "not
     * present", never "assume still fine". */
    return (count > 0 && avg >= cfg->rssi_threshold_dbm) ? 1 : 0;
}

/* ---- main loop ---- */

/* Daemon entry point. Order of operations:
 *   1. Open the log and load nfc-ble-authd.conf (PHONE_MAC, RSSI
 *      threshold/window, RPMsg settings).
 *   2. Load the optional NFC-UID -> phone-MAC pairing table.
 *   3. Start BLE background scanning for every configured/enrolled phone
 *      (see ble_background_scan_init()) - runs continuously from here on,
 *      not tied to any individual tap.
 *   4. Create the RPMsg endpoint towards the M4 firmware and open its
 *      resulting /dev/rpmsg<N> device.
 *   5. Loop forever: read newline-delimited messages off that device,
 *      and for each "NFC:<uid>\n" line, resolve which phone MAC that tag
 *      should be checked against (per-tag table if present, otherwise
 *      the single global PHONE_MAC), check its current BLE proximity
 *      (see check_phone_in_range()), and write "AUTH_OK\n" or
 *      "AUTH_FAIL\n" back on the same device - see PROTOCOL.md for the
 *      full wire format this implements. */
int main(void)
{
    config_t cfg;
    uid_pair_t pairs[MAX_PAIRS];
    int pairs_count;
    char device_path[128];
    int fd;
    char buf[512];
    size_t buf_len = 0;

    log_open();
    load_config(CONFIG_PATH, &cfg);
    log_msg("starting, phone_mac=%s rpmsg_addr=%s rssi_threshold_dbm=%d rssi_window_s=%.0f",
            cfg.phone_mac, cfg.rpmsg_addr, cfg.rssi_threshold_dbm, cfg.rssi_window_s);

    /* load_pairs() returning -1 means the file doesn't exist at all, which
     * we treat as "single-device mode" (pairs_count = 0, and the NFC
     * handling below falls back to cfg.phone_mac for every tag). A
     * present-but-empty or present-with-entries file both come back as
     * a real count >= 0 and enable per-tag lookup, including the
     * "unenrolled UID -> AUTH_FAIL" behavior for a present file. */
    pairs_count = load_pairs(PAIRS_CONFIG_PATH, pairs, MAX_PAIRS);
    if (pairs_count < 0) {
        log_msg("no pairing table at %s, using single PHONE_MAC for all tags", PAIRS_CONFIG_PATH);
        pairs_count = 0;
    } else {
        log_msg("loaded %d NFC-to-BLE pairing(s) from %s", pairs_count, PAIRS_CONFIG_PATH);
    }

    /* Started before create_rpmsg_endpoint() so its own wait (up to
     * ENDPOINT_WAIT_TIMEOUT_S) doubles as extra warm-up time for
     * background BLE sample collection, rather than that time going to
     * waste. */
    ble_background_scan_init(&cfg, pairs, pairs_count);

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
                const char *target_mac;
                int present;
                const char *reply;

                /* Per-tag lookup: if a pairing table was loaded, this
                 * specific tag's UID must be enrolled in it - an
                 * unrecognized UID leaves target_mac NULL, which
                 * check_phone_in_range() below treats as an automatic
                 * AUTH_FAIL (see its own NULL/empty check). Only when no
                 * pairing table exists at all do we fall back to the
                 * single global PHONE_MAC for every tag. */
                if (pairs_count > 0) {
                    target_mac = lookup_mac_for_uid(uid, pairs, pairs_count);
                    if (!target_mac)
                        log_msg("uid=%s not found in pairing table, treating as AUTH_FAIL", uid);
                } else {
                    target_mac = cfg.phone_mac;
                }

                log_msg("NFC scan received, uid=%s - starting BLE proximity check", uid);
                present = target_mac ? check_phone_in_range(&cfg, target_mac) : 0;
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
