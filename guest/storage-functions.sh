# Sourced by trusted PID 1 after it has mounted an exclusive ext4 disk.
storage_id() {
    case "$1" in ''|*[!a-z0-9_-]*) return 1 ;; esac
    [ "${#1}" -le 64 ]
}

storage_initialize() {
    umask 077
    "$bb" mkdir -p /disk/images /disk/containers /disk/volumes || return 1
    # A fresh VM holds the exclusive host lease and has no inherited mounts.
    "$bb" rm -rf /disk/import /disk/leases || return 1
    "$bb" rm -rf -- /disk/containers/*.new /disk/volumes/*.new || return 1
    "$bb" mkdir /disk/leases
}

storage_image_begin() {
    storage_id "$1" && [ "${#1}" = 64 ] || return 1
    storage_image="/disk/images/$1"
    storage_pending=/disk/import/root
    [ ! -e "$storage_image" ] || return 0
    "$bb" mkdir -p "$storage_pending" &&
        "$bb" chmod 0755 "$storage_pending"
}

# Reject symlink ancestors in an inherited tree. Layer parents are prevalidated.
storage_real_dir() {
    checked=$1
    rest=$2
    while [ -n "$rest" ]; do
        part=${rest%%/*}
        checked="$checked/$part"
        [ ! -L "$checked" ] && [ -d "$checked" ] || return 1
        [ "$rest" != "$part" ] || break
        rest=${rest#*/}
    done
}

storage_image_layer() {
    [ ! -e "$storage_image" ] || return 0
    layer=/disk/import/layer
    "$bb" mkdir -m 0755 "$layer" || return 1
    # The staging transport is read-only. Keep a disk-backed temporary tar so
    # both dd and tar errors are observed independently.
    "$bb" dd if=/dev/vdb of=/disk/import/layer.tar bs=512 skip="$1" count="$2" status=none || return 1
    "$bb" tar -xpf /disk/import/layer.tar -C "$layer" || return 1
    "$bb" rm /disk/import/layer.tar || return 1
    "$bb" find "$layer" -name '.wh.*' -type f > /disk/import/list || return 1
    while IFS= read -r marker; do
        rel=${marker#"$layer"/}
        parent=
        case "$rel" in */*) parent=${rel%/*} ;; esac
        leaf=${rel##*/}
        if storage_real_dir "$storage_pending" "$parent"; then
            if [ "$leaf" = .wh..wh..opq ]; then
                "$bb" find "$checked" -mindepth 1 -maxdepth 1 -exec "$bb" rm -rf -- '{}' + || return 1
            else
                "$bb" rm -rf -- "$checked/${leaf#.wh.}" || return 1
            fi
        fi
        "$bb" rm -- "$marker" || return 1
    done </disk/import/list
    "$bb" find "$layer" -mindepth 1 > /disk/import/list || return 1
    while IFS= read -r member; do
        destination="$storage_pending/${member#"$layer"/}"
        if [ ! -L "$member" ] && [ -d "$member" ]; then
            if [ -L "$destination" ] || [ ! -d "$destination" ]; then
                "$bb" rm -rf -- "$destination" && "$bb" mkdir -- "$destination" || return 1
            fi
        else
            "$bb" rm -rf -- "$destination" || return 1
        fi
    done </disk/import/list
    "$bb" cp -a "$layer/." "$storage_pending/" || return 1
    "$bb" rm -rf -- "$layer" /disk/import/list
}

storage_image_commit() {
    [ ! -e "$storage_image" ] || return 0
    "$bb" sync && "$bb" mv -T "$storage_pending" "$storage_image" && "$bb" sync &&
        "$bb" rm -rf /disk/import
}

storage_image_prune() {
    storage_id "$1" || return 1
    [ ! -d "/disk/leases/$1" ] || return 1
    "$bb" rm -rf -- "/disk/images/$1"
}

storage_container_open() {
    storage_id "$1" && storage_id "$2" || return 1
    [ -d "/disk/images/$2" ] || return 1
    local container="/disk/containers/$1" leases="/disk/leases/$2" mode
    if [ ! -e "$container" ]; then
        "$bb" mkdir "$container.new" || return 1
        mode=$("$bb" stat -c %a "/disk/images/$2") || return 1
        "$bb" mkdir "$container.new/upper" "$container.new/work" &&
            "$bb" chmod "$mode" "$container.new/upper" &&
            printf '%s\n' "$2" > "$container.new/image" &&
            "$bb" sync && "$bb" mv -T "$container.new" "$container" && "$bb" sync || return 1
    fi
    [ "$("$bb" cat "$container/image")" = "$2" ] || return 1
    "$bb" mkdir -p "$leases" && "$bb" mkdir "$leases/$1" || return 1
    if "$bb" mount -t overlay overlay -o "nodev,nosuid,lowerdir=/disk/images/$2,upperdir=$container/upper,workdir=$container/work,index=off,metacopy=off" "$3"; then
        return 0
    fi
    "$bb" rmdir "$leases/$1" "$leases" 2>/dev/null
    return 1
}

storage_container_close() {
    storage_id "$1" && storage_id "$2" || return 1
    "$bb" umount "$3" && "$bb" rmdir "/disk/leases/$2/$1" || return 1
    "$bb" rmdir "/disk/leases/$2" 2>/dev/null || true
}

storage_container_remove() {
    storage_id "$1" || return 1
    local container="/disk/containers/$1" image
    [ -d "$container" ] || return 0
    image=$("$bb" cat "$container/image") && storage_id "$image" || return 1
    [ ! -e "/disk/leases/$image/$1" ] || return 1
    "$bb" rm -rf -- "$container"
}

storage_volume() {
    storage_id "$1" || return 1
    local directory="/disk/volumes/$1"
    if [ ! -d "$directory" ]; then
        "$bb" mkdir "$directory.new" || return 1
        "$bb" chown 65534:65534 "$directory.new" &&
            "$bb" chmod 0700 "$directory.new" && "$bb" sync &&
            "$bb" mv -T "$directory.new" "$directory" && "$bb" sync || return 1
    fi
    printf '%s\n' "$directory"
}

storage_volume_remove() {
    storage_id "$1" || return 1
    local directory="/disk/volumes/$1"
    [ -e "$directory" ] || return 0
    [ ! -e "/disk/leases/vol-$1" ] || return 1
    "$bb" rm -rf -- "$directory" && "$bb" sync
}
