#!/usr/bin/env bash
# 共享的 SSH 管理交互：仅从真实终端读取凭据，密码双输且不回显。
# 调用者使用 stdin 将密码传给 CLI，绝不放进命令参数、环境或文件。
prompt_admin_credentials() {
    set +x
    local mode="${1:-both}" tty_fd candidate confirmation LC_ALL=C
    unset admin_user admin_password
    admin_user= admin_password=
    export -n admin_user admin_password candidate confirmation
    if ! { exec {tty_fd}<>/dev/tty; } 2>/dev/null; then
        echo "必须在交互式 SSH 终端中设置管理员凭据（例如 ssh -t）" >&2
        return 1
    fi
    if [[ ! -t $tty_fd ]]; then exec {tty_fd}>&-; return 1; fi
    if [[ "$mode" = both ]]; then
        while true; do
            printf '管理员用户名（3–32位英文字母、数字、点、下划线或短横线）：' >&"$tty_fd"
            if ! IFS= read -r -u "$tty_fd" candidate; then exec {tty_fd}>&-; return 1; fi
            if [[ "$candidate" =~ ^[A-Za-z0-9_.-]{3,32}$ ]]; then admin_user="$candidate"; break; fi
            printf '\n用户名格式不正确，请重新输入。\n' >&"$tty_fd"
        done
    fi
    while true; do
        if ! IFS= read -rs -p "管理员密码（15–256字节，不回显）：" -u "$tty_fd" candidate 2>&"$tty_fd"; then printf '\n' >&"$tty_fd"; exec {tty_fd}>&-; return 1; fi
        printf '\n' >&"$tty_fd"
        if (( ${#candidate} < 15 || ${#candidate} > 256 )) || [[ ! "$candidate" =~ [^[:space:]] ]]; then
            printf '密码不符合长度要求，请重新输入。\n' >&"$tty_fd"; continue
        fi
        if ! IFS= read -rs -p "再次输入密码：" -u "$tty_fd" confirmation 2>&"$tty_fd"; then printf '\n' >&"$tty_fd"; exec {tty_fd}>&-; return 1; fi
        printf '\n' >&"$tty_fd"
        if [[ "$candidate" = "$confirmation" ]]; then admin_password="$candidate"; break; fi
        printf '两次密码不一致，请重新输入。\n' >&"$tty_fd"
    done
    unset candidate confirmation
    exec {tty_fd}>&-
}
