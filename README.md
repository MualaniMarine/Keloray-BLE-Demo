# Keloray BLE Demo

Keloray Light 四通道灯具的定时编排和本地蓝牙工具。可以在浏览器编辑曲线，在电脑和 Android 手机上直接控制灯光及管理灯具定时。

| 入口 | 用途 |
| --- | --- |
| [Keloray Light Scheduler.html](Keloray%20Light%20Scheduler.html) | 编辑四通道曲线，预览相对出光，导入和导出方案，生成发送清单 |
| `tools/windows_ble_demo.py` | Windows 用本机蓝牙读写灯具，使用 Android Demo 导出的加密备份 |
| `tools/usb_ble_demo.py` | 电脑经 ADB 和 Android 手机读写灯具 |
| `android-demo/` | Android 本机蓝牙控制、定时管理、实时日志及配置备份和恢复 |

灯具需要已经入网。电脑和手机端的本地操作使用现有入网配置。独立首次配对仍在验证，细节见[开发日志](DEVLOG.md)。

## 编排灯光方案

1. 用浏览器打开 [Keloray Light Scheduler.html](Keloray%20Light%20Scheduler.html)，选择「灯光曲线」或「协议编排」。
2. 配置时间、星期、四路亮度和渐变。切换「相对出光」「通道亮度」或「目标状态」查看预览。
3. 到「发送清单」选择 Windows 或 Android 命令，核对槽位分配和覆盖选项，再把生成的命令复制到电脑终端运行。

可以把方案导出为 JSON，之后重新导入编辑。相对出光预览采用目前 PAR 实测支持的乘积模型，详见[总亮度与四通道亮度](PROTOCOL_NOTES.md#总亮度与四通道亮度)。

### 扫码从手机下发

1. 在编排器的「发送清单」点「手机扫码」。二维码包含编译后的正式定时，最多 40 条。保持编排器和项目附带的脚本放在原来的目录结构下即可离线生成。
2. 在 Android Demo 0.3.0 或以上打开「定时 → 扫码下发」并允许相机权限。扫码后手机自动读取当前控制器的槽位位图，预览每条的时间、星期、开关、亮度、渐变及分配槽位。
3. 核对控制器和预览后点「确认批量下发」。手机只写确认空闲的槽位，逐条写入并独立读回。容量不足或确认前槽位发生变化时，先重新读取空槽再下发。
4. 未确认的记录可点「单独重试」。手机先检查原槽位，已有相同内容时直接标为读回成功。若原槽被其他定时占用，会保留该定时。

二维码的字段及扫码依赖见[手机方案二维码](PROTOCOL_NOTES.md#手机方案二维码)。

## 安装 Android Demo

手机需要 Android 12 或以上，并支持 BLE 广播。把生成的 `android-demo/build/KelorayDemo.apk` 传到手机，在文件管理器中打开安装。更新已有 Demo 时使用同一签名的 APK 覆盖安装，保留现有灯具配置。

自行构建 APK 需要 Python 3.11 或以上、JDK、Android SDK Platform 34 和 Build Tools 36.1.0。ADB 可用于从电脑安装。

```powershell
python tools/build_android_demo.py --sdk 'C:\path\to\Android\Sdk' --jdk 'C:\path\to\jdk'
```

打开手机蓝牙，为 Demo 授予「附近的设备」权限。已有配置可直接使用。新手机在「备份 → 从加密备份恢复」选择 `.klr` 并输入密码，恢复后即可在灯旁操作。

### 手机直接控制灯具

- 「灯光」可读开关、总亮度及四通道状态，也可分别发送开关、总亮度和四通道亮度。
- 「定时 → 从灯具刷新」读取灯具位图及占用槽位。可以按每周重复新增定时，设置时间、星期、开关、亮度和渐变。新增自动选空槽，编辑会先核对原内容，保存后独立读回比对。渐变按秒输入。选四通道时，最多同时设置开关、总亮度、渐变中的一项。
- 「删除」清理单个槽位，「清空」可选择全部或首尾均包含的槽位范围。确认后执行，再读位图核对。
- 「日志」显示操作、已认证的灯具回包和重试记录。

### 从已配对的原 App 初次导出配置

手头只有原 App 的现有灯具配置时，可用已授权的 root 手机通过 USB 导入 Demo。把示例 MAC 换成目标灯具的地址。

```powershell
python -m pip install pycryptodome
python tools/usb_ble_demo.py --mac 120d4abb9113 setup-standalone
```

完成导入即可断开 USB，并在手机 Demo 备份配置，供以后直接从文件恢复。

### 备份和恢复配置

在手机 Demo 选择「备份 → 导出加密备份」，设定至少 12 个字符的密码。默认文件名使用手机本地时间，例如 `Keloray-Light-2026-12-06_18-49-08.klr`。换手机或重装 Demo 后，可从「备份 → 从加密备份恢复」导入，再刷新定时验证。

每份 `.klr` 保存一个已入网蓝牙节点的 MAC、节点和导出端 Demo 的短地址、网络标识、IV 索引和两把通信密钥。对四路有线控制器，一份备份对应一台控制器及它所驱动的四路。恢复要求控制器仍保留原入网配置，定时和亮度状态可在恢复后从控制器读取。 [字段与恢复范围](PROTOCOL_NOTES.md#灯具加密备份)

## 电脑读写灯具

电脑端命令需要 Python 3.11 或以上与 PyCryptodome。

### Windows 本机蓝牙

把自己的 `.klr` 备份复制到电脑，在灯附近运行下列命令，按提示输入备份密码。查询和发送直接使用 Windows 本机 BLE。

```powershell
python tools/windows_ble_demo.py 'D:\Backups\keloray-lamp.klr' list-timers
```

省略子命令时会查询总亮度和定时位图。若列表提示三段回包缺段，可用下面的 ADB 方式读取相同槽位。[Windows 实测记录](DEVLOG.md#客户端功能及性能验证)

### 通过 ADB

把已配对的 root 手机放在灯附近，打开 Demo，再运行下列命令。多台手机同时连接时，可在子命令前加 `--serial` 设备序列号。

```powershell
python tools/usb_ble_demo.py --mac 120d4abb9113 list-timers
```

升级到 0.1.9 后，ADB 读写可以复用手机扫描。查询收到认证回包就继续，写定时后会独立读回确认。旧 APK 会使用兼容模式。

### 常用子命令

Windows 和 ADB 共用下列参数。在对应的连接命令后加子命令，例如 `list-timers`。

| 子命令 | 功能 |
| --- | --- |
| `listen` | 监听目标灯具广播 |
| `status --tag all` | 查询完整状态。可用 `power`、`master` 或 `channels` 查询单项。 |
| `timers`、`list-timers`、`read-slot 2` | 查看槽位占用、完整定时列表或指定槽位 |
| `write-slot --time 18:57 --days fri --channels 20 40 60 80 --fade 5` | 写入定时并读回核对，默认选空槽 |
| `delete-slot 39 --expect-record <核对记录>` | 按写入结果中的核对记录删除单槽，并确认该槽已空 |
| `clear-timers` | 清空所有定时并读回确认 |
| `clear-timers --range 3-8` | 清空槽位 3 至 8，包含两端。支持 `--force` 跳过单次确认。 |
| `power on`、`power off`、`master 40`、`channels 20 40 60 80` | 即时开关灯或调节亮度 |

`write-slot` 可用 `--slot` 指定槽位，占用槽默认询问是否覆盖。加 `--force` 可跳过询问，仍会在写前核对。`clear-timers` 的全清和范围清都支持 `--force`，所选范围经读回确认为空时才报告成功。

命令会在收发日志之后集中显示结果。`list-timers` 输出槽位、时间、星期、动作和渐变的表格，并标出读失败的槽位。两种电脑连接分别保存自己的 BLE 发送序号。

可在子命令前用 `--listen-ms` 调整监听窗口，或用 `--attempts` 调整尝试次数。ADB 默认会在扫描没拿到匹配回包时尝试从手机 HCI 日志核对，`--no-hci` 可关闭，`--hci-log` 可指定日志。`--wide-scan` 可用于排查扫描过滤问题。

## 资料与测试

- [开发日志](DEVLOG.md)记录抓包、实机验证和各版迭代。
- [协议参考](PROTOCOL_NOTES.md)列出报文结构、星期掩码、渐变时长以及可复核的样本。
- [LICENSE](LICENSE)包含许可证全文。

```powershell
python -m unittest discover -s tests -v
python tools/protocol_demo.py self-test
```
