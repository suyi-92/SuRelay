# SuRelay

轻量多协议节点部署、中转与 VPS 安全管理。安装后输入 **sr** 打开终端控制面板。

## 推荐一键安装

新安装推荐直接使用下面的一键安装指令。在 VPS 上以 root 执行：

1. 部署节点代理：

   ```bash
   bash <(wget -qO- https://raw.githubusercontent.com/suyi-92/SuRelay/main/install.sh)
   ```

2. 只做服务器安全防护：

   ```bash
   bash <(wget -qO- https://raw.githubusercontent.com/suyi-92/SuRelay/main/install.sh) --security-only
   ```

3. 拼车落地机专用纯净底座（三关一留）：

   ```bash
   bash <(wget -qO- https://raw.githubusercontent.com/suyi-92/SuRelay/main/install.sh) --carpool-only
   ```

第二条指令仍会先配置 root 公钥并要求新终端验证登录，再关闭密码登录；随后安装 fail2ban、启用 UFW 并只确保 SSH 端口放行。它不会安装 sing-box、订阅服务、Reality 密钥或客户端节点。已有项目配置不会被重置，已有其他 UFW 规则也会保留。完成后输入 `sr`，选择主菜单的“部署节点代理”，即可继续安装 sing-box；订阅服务保持关闭时，可在“高级维护 → 编辑高级配置并应用”中开启。

第三条 `--carpool-only` 专为接入妙妙屋X等面板的**家宽拼车落地机**设计：在 `--security-only` 基础上自动完成「三关一留」硬化——停用并移除本机 `sing-box` 与订阅服务（防个人代理与拼车流量混跑）、关闭 `systemd-resolved` `5355`（LLMNR/mDNS）与 Nginx 默认 `:80` 欢迎页、全局禁用 IPv6（`sysctl` + `/etc/default/ufw` `IPV6=no`，防双栈绕过与多源暴露），同时完整保留 `qemu-guest-agent` 与已有的 `mmw-relay` 白名单规则。向导及 `sr → VPS 安全 → SSH 来源白名单` 支持将 `SSH_PORT/tcp` 进一步锁定到固定跳板机 `/32` IP（自带当前活跃 `$SSH_CONNECTION` 防自锁校验）；已有 `SuRelay` 机器也可直接在 `sr → VPS 安全 → 切换为拼车纯净底座` 一键转换。

## 旧安装如何更新

在已有 VPS 上以 root 执行，然后重新打开面板：

```bash
sr update
sr
```

旧版没有 `sr` 时，下载入口再用 Bash 更新；这组命令也适用于 Alpine 的 ash：

```sh
curl -fsSL https://raw.githubusercontent.com/suyi-92/SuRelay/main/install.sh -o /tmp/surelay-update.sh
bash /tmp/surelay-update.sh --update
sr
```

更新保留配置、节点身份、密钥、订阅和现有端口，不会自动开启新协议、CF 域名或执行重置，也不会重新打开安装向导。旧默认目录自动迁移到 `/opt/SuRelay`，自定义目录原地更新。新增协议在「节点与订阅 → 配置入口协议」中按需开启；随机端口和默认开启 CF 的设置适用于新装或明确选择引导式重新部署。

自动更新要求源码工作树干净、当前为 `main` 且没有本地独有提交；不能快进时会停止并保留现场。引导部署交接记录处于 `removed` 状态时，可先用 `sr install` 接续；`prepared` 或 `failed` 状态需按备份说明核查恢复。

## 如何卸载（含旧安装）

运行 `sr uninstall`，或选择 `sr → 卸载 SuRelay`。旧版本没有 sr 时执行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/suyi-92/SuRelay/main/install.sh) --uninstall
```

展示清单并备份后，输入 `UNINSTALL` 才卸载。保留 SSH 配置、公钥、系统软件包、代码目录和备份；节点与订阅停止。

## 管理菜单

| 选项 | 功能 |
| --- | --- |
| 开始引导式节点布置 | 备份后清空本项目旧配置，重新填写向导并交接 SSH，关闭旧项目端口 |
| 节点与订阅 | 查看订阅/节点、导出配置、刷新订阅、修改名称和端口、配置入口协议 |
| 出口管理 | HTTP/SOCKS5 与上游 VLESS 的添加、修改、删除和连通性检查 |
| IPv6 设置 | 查看、探测启用、更换地址、关闭 IPv6 节点 |
| 域名与证书 | 配置 CF 域名和凭据、同步 DNS、检查续期、停用域名模式 |
| 服务与诊断 | 状态、启动/停止/重启代理与订阅、日志、配置和监听检查 |
| VPS 安全 | UFW 自定义端口规则、SSH 端口、公钥与密码认证、fail2ban |
| 高级维护 | 更新脚本/内核、备份恢复、高级配置、继续安装/部署节点代理、目录迁移和重置 |
| 卸载 SuRelay | 预览清单、备份并卸载部署，保留 SSH |

纯安全防护模式的主菜单也提供“开始引导式节点布置”，并保留“部署节点代理”、VPS 安全、高级维护和卸载；完成节点部署后恢复完整菜单。

面板在同一屏幕内切换菜单和输入：方向键或数字选择，Enter 确认，Esc 返回，q 退出。节点与订阅页也使用居中面板，直接展示完整链接；**Enter / c** 请求复制完整原始链接（需终端支持 OSC 52），**p** 在当前面板展开/收起原文，便于鼠标选中复制；**←→** 切换节点或订阅格式，**Esc / 0** 返回。过长内容可用 ↑↓ 或 PgUp/PgDn 翻页。添加上游 VLESS 每次完成一个节点，依次填写链接、名称和入口端口后保存。`sr --plain` 使用逐行菜单，`NO_COLOR=1 sr` 关闭颜色。打开菜单只读取状态；更新脚本等常规维护选中后执行，需要核对的变更使用确认/取消选项，不必输入 YES 等确认词；引导式重新部署、重置和卸载仍需核对清单并输入对应确认词。出口编辑会固定已有名称与端口，更新节点不重新生成身份。详细行为与恢复边界见 [SuRelay 管理说明](docs/surelay.md)。

在 Ubuntu 22.04/24.04、Debian 10–13 和 Alpine 3.19（OpenRC，x86_64/aarch64）VPS 上部署 root 公钥登录、fail2ban、UFW 和 sing-box。保留 VLESS + Reality，可另外开启 Hysteria2（HY2）、SOCKS5、Shadowsocks（SS）和 HTTP 入口；默认保留现有节点身份，SSH 分两阶段加固。

## 安装

Ubuntu/Debian 在 VPS 上以 root 执行远程入口，无需提前进入项目目录：

```bash
bash <(wget -qO- https://raw.githubusercontent.com/suyi-92/SuRelay/main/install.sh)
```

Alpine 3.19 默认 shell 是 ash，需要先安装 Bash。以 root 执行：

```sh
apk add --no-cache bash curl ca-certificates
curl -fsSL https://raw.githubusercontent.com/suyi-92/SuRelay/main/install.sh -o /tmp/surelay-install.sh
bash /tmp/surelay-install.sh
```

Alpine 需要已启动的 OpenRC、同版本的 `main`/`community` 软件源以及可用的 IPv4/IPv6 netfilter 权限。`INSTALL_SINGBOX_METHOD="auto"` 会选择固定版本的官方二进制；服务通过 OpenRC 管理。已有配置若写死 `apt`，先改为 `auto`。详细差异、日志和验证范围见 [Alpine 部署说明](docs/alpine.md)。

一键脚本默认安装到 `/opt/SuRelay`。下文的服务器操作都按此路径给出；如果使用了 `RRB_INSTALL_DIR` 或手动下载到其他位置，请替换每处 `cd` 的路径。编辑示例使用 `nano`，保存按 `Ctrl+O`、回车，退出按 `Ctrl+X`；未安装时 Debian/Ubuntu 执行 `sudo apt install nano`，Alpine 以 root 执行 `apk add nano`。

首次安装使用与 `sr` 相同风格的终端向导，依次填写基础信息、服务端口、CF 域名与静态网页、入口协议和管理员公钥。同一组内可查看并修改相关字段，进入下一组后也可返回前面的组继续修改；总览可直接跳回任意组，确认后才写入配置和开始部署。组内用 ↑↓ 或数字选择字段，Enter 编辑；在分组页直接按 **← 上一步 / 下一步 →** 切换，不必再选择编号。文本输入框中的 ← / → 仍用于移动光标，Esc 回到分组。最终总览需明确确认才会保存并部署；文字菜单用 `<` / `>` 切换步骤。

- **基础信息与服务端口**：节点名称、公网 IPv4、SSH、主入口、订阅服务和 Nginx 静态页内部端口。IPv4 自动探测后可改；新安装为这些服务生成互不冲突的 `49152–65535` 高位随机端口，回退修改不会重新抽取。NAT 主机请改为服务商实际映射的本机端口。
- **Cloudflare 域名与静态页**：默认开启。第 1 项进入「开启 / 关闭」选择，Enter 默认保留当前状态，Esc 取消；选择关闭后无需填写域名、邮箱或 Token，按 → 进入下一组。第 2 项「一级子域名」自动建议使用节点名称的小写形式，可修改；第 3 项「域名」填写 Cloudflare 中的根域/Zone。例：节点名称 `AalTR-Verizon` 对应建议 `aaltr-verizon`，域名填 `example.com`，最终节点域名为 `aaltr-verizon.example.com`。再填写证书邮箱和 API Token；Token 输入隐藏显示，需对应 Zone 的 DNS 编辑和 Zone 读取权限，域名应已在 CF 激活。[首次配置说明](docs/cloudflare-domain-preflight.md)。
- **节点协议**：保留 VLESS Reality，按需启用 HY2、SOCKS5、SS 和 HTTP，并填写各自端口与认证参数。四种新增协议默认关闭，启用后自动加入订阅和本地输出。参见[协议配置](docs/protocols.md)。
- **管理员公钥**：可粘贴多把公钥；明确选择复用已有公钥时才使用服务器现有公钥。

首次安装不自动探测或启用 IPv6；需要时安装后使用 **sr → IPv6 设置**，或下文的 -6 维护指令。

普通安装随后显示一条 SSH 验证命令。**保留当前 SSH 窗口，在新终端执行；看到 `root` 后再确认关闭密码登录。** 提示为 `[Y/n]`，默认 `Y`：回车或输入 `y` 继续，输入 `n` 暂停；输入中断也会暂停。命令使用公钥和本地 SSH agent；有口令的私钥需先在本机用 `ssh-add` 加载。

安装默认只显示简短进度、操作影响摘要、必要确认、一次 SSH 验证命令和最终节点；文件清单、底层命令和重复指导写入日志，阶段失败或存在提示时只显示简短说明。完整输出见 `/tmp/surelay-install.log`，确认后的清理详情另存于备份目录的 `plan.txt`；需要在终端查看详情时使用 `RRB_VERBOSE=true`。SSH 准备阶段也会静默 root 后续登录的系统欢迎信息，保留已有登录提示设置。成功后显示 IPv6 节点状态、一个订阅链接及各已启用协议的本地节点链接；订阅链接为青色，本地节点为绿色。重定向输出、`TERM=dumb` 或设置 `NO_COLOR=1` 时使用纯文本。

默认保留 VLESS Reality、Mihomo 订阅、UUID/Reality 密钥和 UDP 转发支持。`DIRECT_PORT` 是 VLESS Reality、域名 HTTPS 订阅和静态网页共用的公网入口，新装也使用高位随机端口；CF 访问地址会带上实际端口。内部订阅服务与 Nginx 各用独立的高位端口；无域名时订阅使用生成的公网 HTTP 端口。以向导总览、`config.env` 和安装输出的实际值为准，旧配置重跑不会轮换端口。其他选项见 [config.example.env](config.example.env)。

来源访问保护默认开启校验：启用 HTTP/SOCKS5 必须填写 `PROXY_SOURCE_ALLOWLIST`；TCP `80/443/8080/8443` 上的 Reality 网页伪装或公网订阅必须填写 `WEB_SOURCE_ALLOWLIST`。这些受限入口要求启用 UFW，并先落实来源规则再启动服务；密码不能替代来源白名单。向导可编辑白名单与实际 NAT 映射，安装后使用 **sr → 高级维护 → 来源白名单与公网端口映射** 修改。[配置与迁移说明](SuRelay-usage.md#551-来源白名单与公网端口映射)。

NAT VPS 若只有服务商分配的业务端口，须把向导中的 `DIRECT_PORT` 随机建议值改为服务商的同号映射端口；Reality 与域名 HTTPS 订阅共用该端口。`SSH_PORT` 仍填写本机监听端口，迁移与验证步骤见 [NAT 端口配置](docs/nat-ports.md)。

**重跑安装会沿用已有 `config.env` 和出口列表，不重新提问或覆盖它们。** 已安装后，需要修改配置并重新运行安装流程：

```bash
cd /opt/SuRelay
sudo nano config.env
sudo bash install.sh
```

不改配置时跳过编辑命令；需要详细输出时，将最后一行换成 `sudo env RRB_VERBOSE=true bash install.sh`。只增删出口无需重跑完整安装，按下文对应步骤操作。

首次只下载项目、生成配置而不部署，可在 VPS 上以 root 执行：

```bash
RRB_RUN_PHASES=false bash <(wget -qO- https://raw.githubusercontent.com/suyi-92/SuRelay/main/install.sh)
```

生成后，按上面的“进入目录 → 编辑 `config.env` → 运行安装”步骤继续部署。

## 开始引导式节点布置

需要把已有机器上 SuRelay 管理的配置全部重新设置时，选择 `sr` 主菜单第一项 **开始引导式节点布置**，或以 root 执行：

```bash
sr redeploy
```

也可从项目目录执行 `bash install.sh --redeploy`。脚本先显示实际清理清单，输入大写 `REDEPLOY` 后备份并核验，再停止旧节点/订阅，清空旧名称、协议、节点身份密钥、订阅 token、出口列表、域名凭据和项目安全设置，重新打开完整向导。旧代理、订阅和项目自定义端口规则会关闭；新配置重新分配高位随机端口，SSH 端口必须不同于旧监听。管理员公钥需明确填写本次使用的公钥，允许填写原公钥。

当前 SSH 登录通道先保留。新端口在交接阶段**只接受本次录入的公钥**，旧端口仍保留旧登录方式；请先在客户端用 `ssh-add` 加载对应私钥，或给验证命令加 `-i` 指定本机私钥。另开终端验证新端口和本次公钥成功后，在 `[y/N]` 提示明确输入 `y`；默认回车会暂停。确认后才移除旧项目 SSH 入口、旧项目放行规则和未被本次选用且可确认属于旧部署的管理员公钥，并撤下新端口的临时验证限制。本次选用的原公钥会保留，并按本次填写的内容保存。

清理后取消向导或暂停 SSH 验证时，旧代理不会自动恢复；交接记录处于 `removed` 状态时，保留当前 SSH 窗口，执行 `sr install`，或再次选择“开始引导式节点布置”/执行 `sr redeploy`，均会接续同一引导，不重复清理。`prepared`、`failed` 或无法校验的记录会阻止继续操作，按打印的备份和错误检查恢复；不要删除交接记录绕过门禁。

清理仅针对本机 SuRelay 管理的配置和端口。无项目归属的手工公钥、其他软件的业务端口、系统 SSH 主机密钥、Cloudflare 远程 DNS 记录、云安全组及 NAT 映射保留；早期版本中无法追溯来源的公钥会说明并保留。该入口会使旧节点与订阅失效，完成后需更新客户端。它与保留历史 SSH 公钥和自定义业务规则的普通 `--reset` 不同；`sr uninstall` 则只卸载、不重新引导。详细边界见[重置安装说明](docs/reset-install.md)。

## 重置后重新安装

需要清空旧部署、重新填写配置并生成全新节点时，在服务器项目目录执行：

```bash
cd /opt/SuRelay
sudo bash install.sh --reset
```

Alpine 以 root 执行 `bash install.sh --reset`，无需 sudo。远程入口也支持追加 `--reset`；Alpine 下载 `install.sh` 后执行 `bash /tmp/surelay-install.sh --reset`。

脚本先显示卸载清单，输入大写 `RESET` 后，将旧文件备份到 `/root/surelay-backups/reset-*` 并核验，然后停止旧节点/订阅、删除项目配置与专用服务、清理项目代理端口规则，再进入全新安装。**旧节点、订阅 token、出口列表会失效或清空，域名模式可能需要重新签发证书。**

系统软件包、当前 SSH 通道及公钥、其他站点/证书/防火墙规则保留。重装仍需另开终端验证 root 公钥登录。`--reset` 不能与 `-6` 或 `RRB_RUN_PHASES=false` 合用；备份失败或路径归属不明时停止。详细清理范围、预览及恢复步骤见 [重置安装说明](docs/reset-install.md)。

## IPv6、CF 域名与 IPv4 不通

CF 在这里提供 DNS 和证书验证，记录必须为**灰云 / DNS only**。A 指向 VPS IPv4，AAAA 指向 VPS IPv6；Reality 流量直接连接 VPS，不能用普通橙云代理。

- 已配置公网 IPv6、开启 IPv6 监听并放行云安全组时，域名订阅可经 IPv6 获取。
- **域名不能绕过被封的 IPv4，也不能保证客户端自动改走 IPv6。** 客户端自身需要可用 IPv6，且 DNS、VPS IPv6 和对应 TCP 端口均可达。
- 订阅和本地链接使用同一套节点：保留原域名/IPv4 节点，并为每个出口增加 `-IPv6` 节点。备用节点直接连接 IPv6，SNI 仍是原 Reality 域名。IPv4 失败时可手动选 `-IPv6`。
- VPS 按实际入站连接的地址族选择 DNS。IPv4 入口经 IPv4 DoH 查询，IPv6 入口经 IPv6 DoH 查询，目标域名与上游服务器域名均优先使用同族地址，单栈目标可使用另一地址族。固定 IP 上游按配置地址连接，最终连通性取决于上游支持。
- `PROXY_IP_VERSION` 控制辅助连接及无入站上下文时的默认解析策略。节点流量按实际入口地址族选择策略，客户端本机 DNS 由客户端设置决定。

首次安装留空 IPv6 的服务器，可先在 VPS 控制台确认已分配公网 IPv6，再执行以下命令自动探测并确认：

```bash
cd /opt/SuRelay
sudo bash install.sh -6
```

也可直接填写 VPS 的真实公网 IPv6（替换下面的示例地址；脚本会修改 `config.env` 并应用，无需手工编辑）：

```bash
cd /opt/SuRelay
sudo bash install.sh -6 2001:db8::10
```

该模式复用现有 UUID、Reality keypair、short-id 和端口，不重跑 SSH；验证双栈监听后刷新已启用的订阅，并在 CF 模式更新 A/AAAA。若订阅或 DNS 发布失败，已验证的本地 IPv6 配置会保留，按下方“常用维护”中的对应步骤重试。同时保留 `/root/surelay-v6-vless.txt`、`/root/surelay-v6-nodes.txt` 和 `/root/surelay-v6-clash.yaml` 三份本地 v6 文件。

如果客户端通过域名拉取订阅时仍卡在 IPv4，可先导入输出的本地 IPv6 节点，或在支持 IPv6 的**客户端电脑**上强制经 IPv6 下载 YAML 后导入（无需进入 VPS 项目目录，文件保存到当前目录）：

```bash
curl -6 --fail --show-error 'https://你的域名:主入口端口/sub/你的token?target=ClashMeta' -o relay.yaml
```

这不会绕过 IPv6 自身的网络故障。勿把域名 HTTPS 链接直接改成 IPv6 字面量，否则证书名称不匹配。

## 订阅与本地导入

在线订阅供 Mihomo / Clash Meta 使用，形式为（443 时可省略端口，新装请使用实际输出的高位端口）：

```text
https://edge.example.com:<主入口端口>/sub/<token>?target=ClashMeta
```

未启用 CF 时为 `http://服务器IP:<配置的订阅端口>/sub/<token>?target=ClashMeta`。脚本优先显示已配置的外部订阅地址，其次显示 IPv4，只有 IPv6 时使用 `[IPv6]` 地址。所有地址返回同一份完整节点。

“本地节点”是一行一个的分享链接，包括 `vless://`、`hysteria2://`、`socks5://`、`ss://` 或 `http://`，只输出已启用的协议；各客户端对 URI 的支持不同，可优先使用 Mihomo 订阅。有家宽或上游出口时会同时输出 VLESS Reality **中转入口**，不会泄露上游原始链接。本地节点是静态副本，后续增删出口需要重新导入；在线订阅可刷新。

重新显示并导出本地文件：

```bash
cd /opt/SuRelay
sudo bash bootstrap.sh --phase output-nodes
```

生成 `/root/surelay-vless.txt`（各协议分享链接，保留旧文件名）、`/root/surelay-clash.yaml`（可本地导入的完整配置）和 `/root/surelay-nodes.txt`（字段明细），权限均为 600。

## 新增或删除出口

安装时只为缺失的出口列表创建空表头。下面分别给出两种出口的完整操作，按需要选择；保持 `config.env` 中 `RESET_PROXY_KEYS="false"`，已有节点的 `tag` 和 `listen_port` 尽量不改。

### 家宽 HTTP/SOCKS 出口

先进入目录，检查密钥保留设置，再编辑出口列表：

```bash
cd /opt/SuRelay
sudo nano home-proxies.csv
```

~~~bash
sudo nano config.env
~~~

在 `config.env` 中保持 `RESET_PROXY_KEYS="false"`。在 `home-proxies.csv` 中保留表头，新增或修改真实出口；删除出口就删除对应数据行：

```csv
tag,type,server,server_port,username,password,network,listen_port
home-01,socks5,proxy.example.com,1080,user,password,tcp,51043
```

保存退出后，应用配置并验证：

```bash
cd /opt/SuRelay
sudo bash bootstrap.sh --phase singbox
sudo bash bootstrap.sh --phase firewall
sudo bash bootstrap.sh --phase validate
```

### 上游 VLESS 出口

先进入目录，检查密钥保留设置，再编辑上游列表：

```bash
cd /opt/SuRelay
sudo nano upstream-nodes.txt
```

~~~bash
sudo nano config.env
~~~

在 `config.env` 中保持 `RESET_PROXY_KEYS="false"`。在 `upstream-nodes.txt` 中保留表头，新增或修改真实上游；删除出口就删除对应数据行：

```csv
tag,node_url,listen_port
relay-01,vless://11111111-2222-4333-8444-555555555555@upstream.example.com:443?security=reality&type=tcp&sni=www.microsoft.com&pbk=PUBLIC_KEY&sid=abcd&flow=xtls-rprx-vision,51044
```

替换为真实上游链接；支持 TCP transport 的普通 VLESS（`security=none`）和 VLESS Reality。也可每行只放一条 `vless://` 链接，让脚本分配名称和端口。`listen_port` 留空从 51043 起分配；为了增删时不改变旧入口，推荐固定端口。CSV 中含逗号的字段需用双引号包裹。

保存退出后，应用配置并验证：

```bash
cd /opt/SuRelay
sudo bash bootstrap.sh --phase singbox
sudo bash bootstrap.sh --phase firewall
sudo bash bootstrap.sh --phase validate
```

两种出口的应用步骤相同：`singbox` 会重新生成配置、检查并重启、刷新订阅，最后显示订阅与本地节点；`firewall` 只调整带本项目注释的规则。上游连通性失败会告警，不代表已经验证出口可用。不要为增删出口删除密钥文件或打开 `RESET_PROXY_KEYS`。

## 常用维护

### 修改节点参数、入口端口或 sing-box 安装方式

参照 [示例配置](config.example.env) 修改 `DIRECT_PORT`、`PROXY_IP_VERSION`、`INSTALL_SINGBOX_METHOD` 等，保存后应用：

```bash
cd /opt/SuRelay
sudo nano config.env
sudo bash bootstrap.sh --phase singbox
sudo bash bootstrap.sh --phase firewall
sudo bash bootstrap.sh --phase validate
```

SSH、SFTP 参数由 SSH 阶段处理，不属于上述节点配置；修改它们时按前面的完整安装流程或 [分阶段流程](docs/install-flow.md) 执行，并保留公钥登录确认步骤。

### 刷新订阅内容

沿用已保存的配置重新生成订阅，无需编辑文件。新增或删除出口请先完成上面的出口应用步骤。

```bash
cd /opt/SuRelay
sudo bash bootstrap.sh --phase subscription
```

### 重试发布 CF A/AAAA

沿用已保存的地址和域名配置，无需编辑文件：

```bash
cd /opt/SuRelay
sudo bash bootstrap.sh --phase cloudflare-dns
```

### 修改域名、CF 或证书配置

在 `config.env` 中调整 `CUSTOM_DOMAIN`、`CLOUDFLARE_*`、`LE_EMAIL` 等，再应用；`singbox` 阶段会同时更新节点、订阅、CF DNS、证书和 Nginx fallback：

```bash
cd /opt/SuRelay
sudo nano config.env
sudo bash bootstrap.sh --phase singbox
sudo bash bootstrap.sh --phase firewall
sudo bash bootstrap.sh --phase validate
```

配置未变、只需重试证书与 Nginx fallback 时，无需编辑文件：

```bash
cd /opt/SuRelay
sudo bash bootstrap.sh --phase custom-domain
```

自有域名模式要求 `NGINX_FALLBACK_HOST` 与 `REALITY_HANDSHAKE_SERVER` 均为 `127.0.0.1`，握手端口必须等于 `NGINX_FALLBACK_PORT`，普通 TLS 只回落到本机静态站点。关闭自有域名时，配置检查和生成会解析外部握手目标、拒绝 Cloudflare 公布的 IP 网段，并固定通过检查的 IP；客户端 SNI 保持原域名。已有部署更新代码后，保留 `RESET_PROXY_KEYS=false`，重跑 `sudo bash bootstrap.sh --phase singbox` 应用防护；外部目标地址变化后也需重新应用。防护范围与配置说明见[Reality 配置](SuRelay-usage.md#56-vlessreality-变量)。

SuRelay 启动、重启 sing-box 及升级内核前，还会审计现有 JSON 中的 Reality 握手目标。旧配置中的外部域名或 CF 地址会被拒绝，需先重新生成配置；更新代码本身不会改写正在运行的服务。

### 继续已暂停的 SSH final

保留当前 SSH 窗口，在新终端验证公钥登录成功后执行，无需编辑配置：

```bash
cd /opt/SuRelay
sudo CONFIRM_ROOT_KEY_LOGIN=yes bash bootstrap.sh --phase ssh-final
```

### 查看详细校验结果

```bash
cd /opt/SuRelay
sudo bash bootstrap.sh --phase validate --verbose
```

### 安装停在“应用配置与验证”

安装/升级软件包时会自动保留已有配置文件（例如 `/etc/sing-box/config.json`），不会等待隐藏的覆盖确认，也不会读取当前 SSH 终端的输入。`DEBIAN_FRONTEND=noninteractive` 本身并不能禁用 dpkg 的配置文件确认，因此脚本同时设置了保留旧配置的策略。后续节点生成阶段仍会根据本项目配置更新 sing-box。

如果运行的是旧版脚本，且日志出现 `*** config.json (Y/I/N/O/D/Z) [default=N] ?`，回到原安装窗口输入 `N` 并回车即可继续；不要在该窗口输入 Shell 命令或另外启动安装器。

新版脚本会实时写入 APT 输出。需要查看当前步骤时，保留安装窗口，另开 SSH 窗口执行：

```bash
tail -f /var/log/surelay.log
```

### APT 提示锁被占用

出现 `lock-frontend`、`Could not get lock`，且日志注明锁由 `unattended-upgr` 等进程持有时，表示系统自动更新或另一个包管理进程正在运行。部署阶段会仅针对锁占用自动重试，最多等待 5 分钟；超过时间后停止。不要删除锁文件或强行终止更新进程。

可先查看自动更新状态（只读）：

```bash
sudo systemctl status apt-daily.service apt-daily-upgrade.service --no-pager
```

等待更新结束后，从项目目录重跑；已有配置和出口列表会保留：

```bash
cd /opt/SuRelay
sudo bash install.sh
```

如需延长每条 APT 命令的锁等待时间，可将最后一行改为 `sudo env RRB_APT_LOCK_TIMEOUT=600 bash install.sh`。网络、软件源、软件包或 dpkg 配置错误不会按锁占用重试；控制台只显示本次失败命令的日志末尾，完整历史仍保留在阶段日志中。

### 回滚

先阅读 [恢复说明](docs/recovery.md)，保留当前还能登录的 SSH 窗口，再执行：

```bash
cd /opt/SuRelay
sudo CONFIRM_ROLLBACK=yes bash bootstrap.sh --phase rollback
```

云厂商安全组需要按实际配置放行 SSH、VLESS Reality、中转入口、SOCKS5 和 HTTP 的 **TCP** 端口；HY2 使用 **UDP**，启用 UDP 的 SS 还需要同号 **UDP**。IPv4/IPv6 分别检查。无 CF 时还需订阅 HTTP 端口；CF 模式且 `SUBSCRIPTION_PORT` 留空时无需公网开放内部订阅端口。VLESS 的 UDP 封装在 TCP/Reality 中，不需要额外放行同号 UDP。

安装日志：`/tmp/surelay-install.log`；阶段日志：`/var/log/surelay.log`；配置备份：`/root/surelay-backups/`。

订阅 URL/token、节点链接、`config.env`、出口列表及 Reality 私钥都不要公开。未启用域名时内置订阅为 HTTP，建议在云安全组限制来源；完整路径和权限见 [路径说明](docs/path-map.md)。
