#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 || $2 != -- || ! $1 =~ ^(forgejo|gitea|both)$ ]]; then
  echo "Usage: bash $0 {forgejo|gitea|both} -- command [args...]" >&2
  exit 2
fi
selection=$1
shift 2

export MSYS_NO_PATHCONV=1
containers=()
cleanup() {
  if (( ${#containers[@]} )); then
    docker rm -fv "${containers[@]}" >/dev/null
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

pull_image() {
  local image=$1 attempt
  if docker image inspect "$image" >/dev/null 2>&1; then
    return 0
  fi
  for attempt in 1 2 3; do
    if docker pull "$image" >&2; then
      return 0
    fi
    if (( attempt < 3 )); then
      echo "Retrying docker pull $image (attempt $((attempt + 1))/3)..." >&2
      sleep $((attempt * 5))
    fi
  done
  return 1
}

start() {
  local binary=$1 image=$2 prefix=$3 container url token port
  pull_image "$image"
  container=$(docker run --detach --publish 127.0.0.1::3000 \
    --env GITEA__database__DB_TYPE=sqlite3 \
    --env GITEA__security__INSTALL_LOCK=true \
    --env GITEA__server__DISABLE_SSH=true \
    --env GITEA__service__DISABLE_REGISTRATION=true \
    "$image")
  containers+=("$container")
  port=$(docker port "$container" 3000/tcp)
  url="http://$port"

  local ready=false
  for ((attempt = 0; attempt < 60; attempt++)); do
    if curl --disable --fail --silent --max-time 2 "$url/api/v1/version" >/dev/null; then
      ready=true
      break
    fi
    sleep 1
  done
  if [[ $ready != true ]]; then
    echo "$binary did not start at $url" >&2
    return 1
  fi

  docker exec --user git "$container" "$binary" admin user create --config /data/gitea/conf/app.ini \
    --username integration --email integration@example.invalid --random-password --admin >/dev/null
  token=$(docker exec --user git "$container" "$binary" admin user generate-access-token --config /data/gitea/conf/app.ini \
    --username integration --token-name integration --scopes all --raw)
  if [[ ! $token =~ ^[[:xdigit:]]+$ ]]; then
    echo "Could not generate a token for $binary" >&2
    return 1
  fi

  printf 'header = "Authorization: token %s"\n' "$token" |
    curl --disable -K - --fail --silent --show-error --max-time 30 \
      --header 'Content-Type: application/json' \
      --data '{"name":"connector-lifecycle","private":true,"auto_init":true,"default_branch":"main"}' \
      "$url/api/v1/user/repos" >/dev/null

  export "${prefix}_TEST_URL=$url" "${prefix}_TEST_TOKEN=$token"
  echo "$binary fixture ready at $url" >&2
}

if [[ $selection == both || $selection == forgejo ]]; then
  start forgejo codeberg.org/forgejo/forgejo:10 FORGEJO
fi
if [[ $selection == both || $selection == gitea ]]; then
  start gitea gitea/gitea:1.23 GITEA
fi
"$@"
