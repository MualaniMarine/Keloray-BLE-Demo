# BetterKeloray

Keloray Light 四通道灯具的定时编排和本地蓝牙工具。可以在浏览器编辑曲线，在电脑上读写灯具定时，也可以用 Android Demo 查看已保存的定时。

| 入口 | 用途 |
| --- | --- |
| [Keloray Light Scheduler.html](Keloray%20Light%20Scheduler.html) | 编辑四通道曲线，预览相对出光，导入和导出方案，生成发送清单 |
| `tools/windows_ble_demo.py` | Windows 用本机蓝牙读写灯具，使用 Android Demo 导出的加密备份 |
| `tools/usb_ble_demo.py` | 电脑经 ADB 和 Android 手机读写灯具 |
| `android-demo/` | Android Demo，支持直接读取定时以及配置备份和恢复 |

灯具需要已经入网。电脑和手机端的本地操作使用现有入网配置。独立首次配对仍在验证，细节见[开发日志](DEVLOG.md)。

## 编排灯光方案

1. 用浏览器打开 [Keloray Light Scheduler.html](Keloray%20Light%20Scheduler.html)，选择「灯光曲线」或「协议编排」。
2. 配置时间、星期、四路亮度和渐变。切换「相对出光」「通道亮度」或「目标状态」查看预览。
3. 到「发送清单」选择 Windows 或 Android 命令，核对槽位分配和覆盖选项，再把生成的命令复制到电脑终端运行。

可以把方案导出为 JSON，之后重新导入编辑。相对出光预览采用目前 PAR 实测支持的乘积模型，详见[总亮度与四通道亮度](PROTOCOL_NOTES.md#总亮度与四通道亮度)。

## 安装 Android Demo

手机需要 Android 12 或以上，并支持 BLE 广播。电脑端命令需要 Python 3.11 或以上与 PyCryptodome。构建 APK 还需要 JDK、ADB、Android SDK Platform 34 和 Build Tools 36.1.0。

```powershell
python -m pip install pycryptodome
python tools/build_android_demo.py --sdk 'C:\path\to\Android\Sdk' --jdk 'C:\path\to\jdk'
adb install -r android-demo/build/KelorayDemo.apk
adb shell am start -n dev.betterkeloray.demo/.MainActivity
```

打开手机蓝牙，为 Demo 授予「附近的设备」权限。使用 ADB 时，手机要允许 USB 调试，并通过原 App 完成目标灯具的配对。此工具使用已授权的 root ADB 读取该灯具的现有通信配置。

### 手机直接刷新定时

首次通过 USB 导入现有灯具配置。把示例 MAC 换成目标灯具的地址。

```powershell
python tools/usb_ble_demo.py --mac 120d4abb9113 setup-standalone
```

导入后可以断开 USB。在灯旁打开「定时列表」，点「从灯具刷新」。Demo 会读取位图并逐个查询占用槽位，显示时间、星期、动作和渐变。「实时日志」可查看收发和重试进度。

### 备份和恢复配置

在手机 Demo 选择「灯具备份 → 导出加密备份」，设定至少 12 个字符的密码并保存 `.klr`。换手机或重装 Demo 后，可从「灯具备份 → 从加密备份恢复」导入，再刷新定时验证。

备份保存灯具的通信配置，定时在恢复后从灯具读回。恢复要求灯具继续保留原入网配置。备份文件和密码由设备所有者保存。

## 电脑读写灯具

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
