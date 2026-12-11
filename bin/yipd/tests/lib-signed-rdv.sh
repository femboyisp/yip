# Shared helper sourced by the rendezvous-backed `run-netns-*.sh` tests so
# every netns/CI test registers with a CA-signed record (`--roots` +
# `--network-id`) rather than `--allow-unsigned`.
#
# Expected variables before calling `setup_signed_rdv`:
#   YIPD         path to yipd binary
#   RDV          path to yip-rendezvous binary
#   TMPDIR_TEST  writable scratch directory cleaned up by the caller
# Optional:
#   YIPCA        path to yip-ca binary (auto-detected next to RDV or YIPD if unset)
#
# Sets:
#   YIPCA, CA_PRIV, CA_PUB, NETWORK_ID, ROOTS_FILE, RDV_SIGNED_ARGS (array)

setup_signed_rdv() {
    if [ -z "${YIPCA:-}" ]; then
        local rdv_dir yipd_dir
        rdv_dir="$(dirname "$RDV")"
        yipd_dir="$(dirname "$YIPD")"
        if [ -x "${rdv_dir}/yip-ca" ]; then
            YIPCA="${rdv_dir}/yip-ca"
        elif [ -x "${yipd_dir}/yip-ca" ]; then
            YIPCA="${yipd_dir}/yip-ca"
        elif [ -x "${yipd_dir}/../debug/yip-ca" ]; then
            YIPCA="${yipd_dir}/../debug/yip-ca"
        else
            echo "[error] yip-ca binary not found (checked next to RDV/YIPD); set YIPCA or run 'cargo build -p yip-ca'" >&2
            exit 1
        fi
    fi

    NETWORK_ID="${NETWORK_ID:-0102030405060708090a0b0c0d0e0f10}"

    local ca_out
    ca_out="$("$YIPCA" genkey)"
    CA_PRIV="$(echo "$ca_out" | grep '^ca_private=' | cut -d= -f2)"
    CA_PUB="$(echo "$ca_out" | grep '^ca_public=' | cut -d= -f2)"

    local roots_in="$TMPDIR_TEST/roots.in"
    ROOTS_FILE="$TMPDIR_TEST/roots.hex"
    echo "$CA_PUB 127.0.0.1:1" > "$roots_in"
    echo "$CA_PRIV" | "$YIPCA" sign-roots --roots "$roots_in" --version 1 > "$ROOTS_FILE"

    RDV_SIGNED_ARGS=(--roots "$ROOTS_FILE" --network-id "$NETWORK_ID")
}

# Print the mesh/signed-rendezvous global config lines for a node and write its
# signed cert file to `<cert_path>`.
# Usage: emit_signed_node_cfg <member_pub> <pq_pub> <cert_path>
emit_signed_node_cfg() {
    local member_pub="$1" pq_pub="$2" cert_path="$3"
    local sk signpriv signpub
    sk="$("$YIPCA" genkey)"
    signpriv="$(echo "$sk" | grep '^ca_private=' | cut -d= -f2)"
    signpub="$(echo "$sk" | grep '^ca_public=' | cut -d= -f2)"
    echo "$CA_PRIV" | "$YIPCA" sign-cert \
        --member "$member_pub" --member-sign "$signpub" \
        --network "$NETWORK_ID" --days 30 --pq-key "$pq_pub" > "$cert_path"
    # Pin `shards=1` so 1-peer `poll`/`uring` netns tests that load `cert`/`roots`
    # only for CA-signed rendezvous actually exercise PollDriver/UringDriver rather
    # than triggering `shards=auto` multi-shard epoll (`SO_REUSEPORT` SPSC hops).
    cat <<EOF
ca_public=${CA_PUB}
member_sign_private=${signpriv}
network_id=${NETWORK_ID}
cert=${cert_path}
roots=${ROOTS_FILE}
shards=1
EOF
}
