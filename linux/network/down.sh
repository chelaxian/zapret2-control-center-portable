#!/bin/bash
set -u
NETNS=${ZAPRET_NETNS:-zapretns}
VETH_ROOT=${ZAPRET_VETH_ROOT:-veth-zr}
ip link del "$VETH_ROOT" 2>/dev/null || true
ip netns del "$NETNS" 2>/dev/null || true
