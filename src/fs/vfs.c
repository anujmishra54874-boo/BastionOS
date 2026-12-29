#include <bastion/fs.h>
#include <bastion/mm.h>
#include <bastion/drivers.h>
#include <bastion/string.h>

static vfs_node_t *g_root = NULL;

static vfs_node_t *alloc_node(const char *name, uint8_t type, uint32_t mode, uid_t uid, gid_t gid) {
    vfs_node_t *n = (vfs_node_t *)kzalloc(sizeof(vfs_node_t));
    if (!n) return NULL;
    strlcpy(n->name, name, sizeof(n->name));
    n->type = type;
    n->mode = mode;
    n->uid = uid;
    n->gid = gid;
    n->mtime = rtc_unix_epoch();
    return n;
}

void vfs_init(void) {
    g_root = alloc_node("/", VFS_DIR, 0755, 0, 0);
    g_root->parent = g_root;
}

vfs_node_t *vfs_root(void) { return g_root; }

void vfs_normalize_path(const char *cwd, const char *path, char *out, size_t cap) {
    char combined[VFS_PATH_MAX * 2];
    if (!path || !*path) {
        strlcpy(out, cwd ? cwd : "/", cap);
        return;
    }
    if (path[0] == '/') {
        strlcpy(combined, path, sizeof(combined));
    } else {
        snprintf(combined, sizeof(combined), "%s/%s", cwd ? cwd : "/", path);
    }

    char *parts[32];
    int depth = 0;
    char *save = NULL;
    char *tok = strtok_r(combined, "/", &save);
    while (tok) {
        if (strcmp(tok, ".") == 0) {
            /* skip */
        } else if (strcmp(tok, "..") == 0) {
            if (depth > 0) depth--;
        } else if (depth < 32) {
            parts[depth++] = tok;
        }
        tok = strtok_r(NULL, "/", &save);
    }

    if (depth == 0) {
        strlcpy(out, "/", cap);
        return;
    }
    out[0] = '\0';
    for (int i = 0; i < depth; i++) {
        strlcat(out, "/", cap);
        strlcat(out, parts[i], cap);
    }
}

static vfs_node_t *find_child(vfs_node_t *dir, const char *name) {
    if (!dir || dir->type != VFS_DIR) return NULL;
    for (vfs_node_t *c = dir->first_child; c; c = c->next_sibling) {
        if (strcmp(c->name, name) == 0) return c;
    }
    return NULL;
}

vfs_node_t *vfs_resolve(const char *abs_path) {
    if (!g_root || !abs_path) return NULL;
    if (strcmp(abs_path, "/") == 0) return g_root;

    char tmp[VFS_PATH_MAX];
    strlcpy(tmp, abs_path, sizeof(tmp));
    vfs_node_t *cur = g_root;
    char *save = NULL;
    char *tok = strtok_r(tmp, "/", &save);
    while (tok && cur) {
        if (strcmp(tok, ".") == 0) {
            /* no-op */
        } else if (strcmp(tok, "..") == 0) {
            cur = cur->parent ? cur->parent : g_root;
        } else {
            cur = find_child(cur, tok);
        }
        tok = strtok_r(NULL, "/", &save);
    }
    return cur;
}

static vfs_node_t *resolve_parent(const char *abs_path, char *leaf_out, size_t leaf_cap) {
    char tmp[VFS_PATH_MAX];
    strlcpy(tmp, abs_path, sizeof(tmp));
    char *slash = strrchr(tmp, '/');
    if (!slash) return NULL;
    strlcpy(leaf_out, slash + 1, leaf_cap);
    if (slash == tmp) return g_root;
    *slash = '\0';
    return vfs_resolve(tmp);
}

bool vfs_check_perm(const vfs_node_t *node, uid_t uid, gid_t gid, int need_mask) {
    if (!node) return false;
    if (uid == 0) return true;
    uint32_t shift;
    if (uid == node->uid) shift = 6;
    else if (gid == node->gid) shift = 3;
    else shift = 0;
    uint32_t bits = (node->mode >> shift) & 0x7;
    return (bits & (uint32_t)need_mask) == (uint32_t)need_mask;
}

vfs_node_t *vfs_create_dir(const char *abs_path, uint32_t mode, uid_t uid, gid_t gid) {
    vfs_node_t *existing = vfs_resolve(abs_path);
    if (existing) return (existing->type == VFS_DIR) ? existing : NULL;

    char leaf[VFS_NAME_MAX];
    vfs_node_t *parent = resolve_parent(abs_path, leaf, sizeof(leaf));
    if (!parent || parent->type != VFS_DIR || !leaf[0]) return NULL;

    vfs_node_t *d = alloc_node(leaf, VFS_DIR, mode, uid, gid);
    if (!d) return NULL;
    d->parent = parent;
    d->next_sibling = parent->first_child;
    parent->first_child = d;
    return d;
}

vfs_node_t *vfs_create_file(const char *abs_path, uint32_t mode, uid_t uid, gid_t gid) {
    vfs_node_t *existing = vfs_resolve(abs_path);
    if (existing) return (existing->type == VFS_FILE) ? existing : NULL;

    char leaf[VFS_NAME_MAX];
    vfs_node_t *parent = resolve_parent(abs_path, leaf, sizeof(leaf));
    if (!parent || parent->type != VFS_DIR || !leaf[0]) return NULL;

    vfs_node_t *f = alloc_node(leaf, VFS_FILE, mode, uid, gid);
    if (!f) return NULL;
    f->parent = parent;
    f->next_sibling = parent->first_child;
    parent->first_child = f;
    return f;
}

int vfs_unlink(const char *abs_path) {
    vfs_node_t *n = vfs_resolve(abs_path);
    if (!n || n == g_root) return -ENOENT;
    if (n->immutable || n->type == VFS_PROC) return -EPERM;
    if (n->type == VFS_DIR && n->first_child) return -ENOTEMPTY;

    vfs_node_t *p = n->parent;
    if (!p) return -EIO;
    vfs_node_t **pp = &p->first_child;
    while (*pp) {
        if (*pp == n) {
            *pp = n->next_sibling;
            if (n->data) kfree(n->data);
            kfree(n);
            return 0;
        }
        pp = &(*pp)->next_sibling;
    }
    return -ENOENT;
}

ssize_t vfs_read_file(const char *abs_path, void *buf, size_t max_len) {
    vfs_node_t *n = vfs_resolve(abs_path);
    if (!n) return -ENOENT;
    if (n->type == VFS_DIR) return -EISDIR;
    if (n->read_cb) return n->read_cb(n, 0, buf, max_len);
    if (!n->data || n->size == 0) return 0;
    size_t copy = MIN(n->size, max_len);
    memcpy(buf, n->data, copy);
    return (ssize_t)copy;
}

ssize_t vfs_write_file(const char *abs_path, const void *data, size_t len, bool append) {
    vfs_node_t *n = vfs_resolve(abs_path);
    if (!n) {
        n = vfs_create_file(abs_path, 0644, 0, 0);
        if (!n) return -EIO;
    }
    if (n->type == VFS_DIR) return -EISDIR;
    if (n->type == VFS_PROC || n->immutable) return -EROFS;
    if (n->write_cb) return n->write_cb(n, append ? n->size : 0, data, len);

    size_t offset = append ? n->size : 0;
    size_t needed = offset + len;
    if (needed > 131072) return -ENOSPC; /* 128 KiB per ramfs file */
    if (needed > n->capacity) {
        size_t new_cap = MAX(needed, 256);
        uint8_t *nb = (uint8_t *)krealloc(n->data, new_cap);
        if (!nb) return -ENOMEM;
        n->data = nb;
        n->capacity = new_cap;
    }
    if (len > 0 && data) {
        memcpy(n->data + offset, data, len);
    }
    n->size = needed;
    n->mtime = rtc_unix_epoch();
    return (ssize_t)len;
}

int vfs_stat(const char *abs_path, vfs_stat_t *st) {
    vfs_node_t *n = vfs_resolve(abs_path);
    if (!n || !st) return -ENOENT;
    strlcpy(st->name, n->name, sizeof(st->name));
    st->type = n->type;
    st->mode = n->mode;
    st->uid = n->uid;
    st->gid = n->gid;
    st->size = n->size;
    st->mtime = n->mtime;
    return 0;
}

int vfs_chmod(const char *abs_path, uint32_t mode) {
    vfs_node_t *n = vfs_resolve(abs_path);
    if (!n) return -ENOENT;
    n->mode = mode & 0777;
    return 0;
}

int vfs_chown(const char *abs_path, uid_t uid, gid_t gid) {
    vfs_node_t *n = vfs_resolve(abs_path);
    if (!n) return -ENOENT;
    n->uid = uid;
    n->gid = gid;
    return 0;
}

int vfs_copy(const char *src, const char *dst) {
    vfs_node_t *s = vfs_resolve(src);
    if (!s || s->type == VFS_DIR) return -ENOENT;
    uint8_t *buf = (uint8_t *)kmalloc(65536);
    if (!buf) return -ENOMEM;
    ssize_t n = vfs_read_file(src, buf, 65536);
    if (n < 0) { kfree(buf); return (int)n; }
    ssize_t w = vfs_write_file(dst, buf, (size_t)n, false);
    kfree(buf);
    return (w < 0) ? (int)w : 0;
}

void vfs_get_full_path(const vfs_node_t *node, char *out, size_t cap) {
    if (!node || node == g_root) {
        strlcpy(out, "/", cap);
        return;
    }
    char parts[16][VFS_NAME_MAX];
    int depth = 0;
    const vfs_node_t *cur = node;
    while (cur && cur != g_root && depth < 16) {
        strlcpy(parts[depth++], cur->name, VFS_NAME_MAX);
        cur = cur->parent;
    }
    out[0] = '\0';
    for (int i = depth - 1; i >= 0; i--) {
        strlcat(out, "/", cap);
        strlcat(out, parts[i], cap);
    }
}
