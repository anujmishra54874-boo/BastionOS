#ifndef BASTION_FS_H
#define BASTION_FS_H

#include <bastion/types.h>

#define VFS_NAME_MAX  64
#define VFS_PATH_MAX  256
#define VFS_MAX_FDS   16

#define VFS_FILE      1
#define VFS_DIR       2
#define VFS_PROC      3

#define VFS_O_RDONLY  0x01
#define VFS_O_WRONLY  0x02
#define VFS_O_RDWR    0x03
#define VFS_O_CREAT   0x04
#define VFS_O_TRUNC   0x08
#define VFS_O_APPEND  0x10

typedef struct vfs_node vfs_node_t;

typedef struct {
    char     name[VFS_NAME_MAX];
    uint8_t  type;
    uint32_t mode;
    uid_t    uid;
    gid_t    gid;
    size_t   size;
    uint64_t mtime;
} vfs_stat_t;

typedef ssize_t (*vfs_read_fn)(vfs_node_t *node, size_t offset, void *buf, size_t len);
typedef ssize_t (*vfs_write_fn)(vfs_node_t *node, size_t offset, const void *buf, size_t len);

struct vfs_node {
    char        name[VFS_NAME_MAX];
    uint8_t     type;
    uint32_t    mode;     /* POSIX rwxrwxrwx bits (octal 0755 etc.) */
    uid_t       uid;
    gid_t       gid;
    size_t      size;
    size_t      capacity;
    uint8_t    *data;
    uint64_t    mtime;
    vfs_node_t *parent;
    vfs_node_t *first_child;
    vfs_node_t *next_sibling;
    vfs_read_fn read_cb;
    vfs_write_fn write_cb;
    bool        immutable;
};

void        vfs_init(void);
vfs_node_t *vfs_root(void);
void        vfs_normalize_path(const char *cwd, const char *path, char *out, size_t cap);
vfs_node_t *vfs_resolve(const char *abs_path);
bool        vfs_check_perm(const vfs_node_t *node, uid_t uid, gid_t gid, int need_mask);
vfs_node_t *vfs_create_file(const char *abs_path, uint32_t mode, uid_t uid, gid_t gid);
vfs_node_t *vfs_create_dir(const char *abs_path, uint32_t mode, uid_t uid, gid_t gid);
int         vfs_unlink(const char *abs_path);
ssize_t     vfs_read_file(const char *abs_path, void *buf, size_t max_len);
ssize_t     vfs_write_file(const char *abs_path, const void *data, size_t len, bool append);
int         vfs_stat(const char *abs_path, vfs_stat_t *st);
int         vfs_chmod(const char *abs_path, uint32_t mode);
int         vfs_chown(const char *abs_path, uid_t uid, gid_t gid);
int         vfs_copy(const char *src, const char *dst);
void        vfs_get_full_path(const vfs_node_t *node, char *out, size_t cap);

/* ramfs & procfs */
void ramfs_populate_defaults(void);
void procfs_init(void);

#endif /* BASTION_FS_H */
