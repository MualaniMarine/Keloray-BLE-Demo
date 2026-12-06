
param([string] $Mac, [Alias('Frame')][string] $Frames, [int] $ListenMs = 3150, [switch] $Stream)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$watchType=[Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher,Windows.Devices.Bluetooth,ContentType=WindowsRuntime]
$pubType=[Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementPublisher,Windows.Devices.Bluetooth,ContentType=WindowsRuntime]
$advType=[Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisement,Windows.Devices.Bluetooth,ContentType=WindowsRuntime]
$sectionType=[Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementDataSection,Windows.Devices.Bluetooth,ContentType=WindowsRuntime]
$manufacturerType=[Windows.Devices.Bluetooth.Advertisement.BluetoothLEManufacturerData,Windows.Devices.Bluetooth,ContentType=WindowsRuntime]
$bufferType=[System.Runtime.InteropServices.WindowsRuntime.WindowsRuntimeBufferExtensions]
$cs=@'
using System;
using System.Collections.Generic;
using System.Linq;
using System.Linq.Expressions;
using System.Reflection;
using System.Threading;

public sealed class KeloWinPulse {
    private readonly object gate = new object();
    private Timer timer;
    private object active;
    private MethodInfo stop;

    public void Arm(object publisher, Type publisherType) {
        lock (gate) {
            active = publisher;
            stop = publisherType.GetMethod("Stop");
            timer = new Timer(Expire, publisher, 550, Timeout.Infinite);
        }
    }

    private void Expire(object publisher) {
        lock (gate) {
            if (!ReferenceEquals(publisher, active)) return;
            try { StopCurrent(); }
            catch (TargetInvocationException) { }
        }
    }

    public void Stop() { lock (gate) { StopCurrent(); } }

    private void StopCurrent() {
        if (timer == null) return;
        timer.Dispose();
        timer = null;
        object publisher = active;
        active = null;
        stop.Invoke(publisher, null);
    }
}

public sealed class KeloWinScan {
    private readonly List<string> frames = new List<string>();
    private ulong mac;
    private EventInfo incoming;
    private object token;
    private PropertyInfo address, advertisement, manufacturers, count, item, data, company;
    private MethodInfo toArray;
    public int Reports, Target, Invalid, LastRssi;
    public bool Live;
    private PropertyInfo signal;
    public void Attach(object watcher, Type watcherType, Type advType, Type manufacturerType, Type bufferType, ulong target) {
        mac = target;
        incoming = watcherType.GetEvent("Received");
        var parameters = incoming.EventHandlerType.GetMethod("Invoke").GetParameters();
        var p0 = Expression.Parameter(parameters[0].ParameterType);
        var p1 = Expression.Parameter(parameters[1].ParameterType);
        address = p1.Type.GetProperty("BluetoothAddress");
        signal = p1.Type.GetProperty("RawSignalStrengthInDBm");
        advertisement = p1.Type.GetProperty("Advertisement");
        manufacturers = advType.GetProperty("ManufacturerData");
        item = manufacturers.PropertyType.GetProperty("Item");
        count = manufacturers.PropertyType.GetInterfaces().Select(x => x.GetProperty("Count")).First(x => x != null);
        data = manufacturerType.GetProperty("Data");
        company = manufacturerType.GetProperty("CompanyId");
        toArray = bufferType.GetMethods().First(x => x.Name == "ToArray" && x.GetParameters().Length == 1);
        var call = Expression.Call(Expression.Constant(this), GetType().GetMethod("Receive"), Expression.Convert(p1, typeof(object)));
        var handler = Expression.Lambda(incoming.EventHandlerType, call, p0, p1).Compile();
        token = incoming.GetAddMethod().Invoke(watcher, new object[]{handler});
    }
    public void Detach(object watcher) {
        incoming.GetRemoveMethod().Invoke(watcher, new object[]{token});
    }
    public void Receive(object args) {
        lock (frames) {
            Reports++;
            if ((ulong)address.GetValue(args,null) != mac) return;
            Target++;
            LastRssi = (short)signal.GetValue(args,null);
            try {
                object entries = manufacturers.GetValue(advertisement.GetValue(args,null),null);
                int n = (int)count.GetValue(entries,null);
                for (int i=0;i<n;i++) {
                    object record=item.GetValue(entries,new object[]{i});
                    byte[] value=(byte[])toArray.Invoke(null,new object[]{data.GetValue(record,null)});
                    if (value.Length != 24) continue;
                    ushort id=(ushort)company.GetValue(record,null);
                    var encoded=new byte[26];
                    encoded[0]=(byte)id;
                    encoded[1]=(byte)(id>>8);
                    Array.Copy(value,0,encoded,2,value.Length);
                    string hex = BitConverter.ToString(encoded).Replace("-", "");
                    if (Live) Console.WriteLine("RX {0} {1}", LastRssi, hex);
                    else frames.Add(hex);
                }
            } catch { Invalid++; }
        }
    }
    public string[] Samples() { lock(frames) { return frames.ToArray(); } }
}
'@
Add-Type -TypeDefinition $cs
$watch = New-Object $watchType.FullName
$watch.ScanningMode='Passive'
$scan=New-Object KeloWinScan
$scan.Attach($watch.PSObject.BaseObject,$watchType,$advType,$manufacturerType,$bufferType,[Convert]::ToUInt64($Mac,16))
$publishers=@()
$publishError=''
$queued = @()
if ($Frames) { $queued = $Frames -split ',' }
$txMs = if ($queued.Count -gt 1) { 650 } else { 950 }
$property=$advType.GetProperty('DataSections')
$adder=$property.PropertyType.GetInterfaces() | ForEach-Object {$_.GetMethod('Add')} | Where-Object { $_ } | Select-Object -First 1

function New-KeloPublisher([string] $frame) {
    if ($frame -notmatch '^[0-9a-f]{52}$') { throw 'Expected a 26-byte encrypted frame' }
    [byte[]] $wire=for($i=0;$i -lt $frame.Length;$i+=2){[Convert]::ToByte($frame.Substring($i,2),16)}
    $publisher = New-Object $pubType.FullName
    $section = New-Object $sectionType.FullName
    $section.DataType = [byte]255
    $section.Data = [System.Runtime.InteropServices.WindowsRuntime.WindowsRuntimeBufferExtensions]::AsBuffer($wire)
    $records = $property.GetValue($publisher.Advertisement,$null)
    $arguments = New-Object 'object[]' 1
    $arguments.SetValue($section.PSObject.BaseObject,0)
    $adder.Invoke($records.PSObject.BaseObject,$arguments) | Out-Null
    return $publisher
}

function Start-KeloPublisher($publisher) {
    $publisher.Start()
    $start = [Diagnostics.Stopwatch]::StartNew()
    while ([string]$publisher.Status -in @('Created','Waiting') -and $start.ElapsedMilliseconds -lt 800) {
        Start-Sleep -Milliseconds 25
    }
    if ([string]$publisher.Status -ne 'Started') { throw "BLE publisher status: $($publisher.Status)" }
}

if ($Stream) {
    $scan.Live = $true
    $publisher = $null
    $pulse = New-Object KeloWinPulse
    try {
        $watch.Start()
        Start-Sleep -Milliseconds 500
        if ([string]$watch.Status -ne 'Started') { throw "BLE watcher status: $($watch.Status)" }
        [Console]::WriteLine('READY')
        while ($null -ne ($line = [Console]::ReadLine())) {
            if ($line -eq 'STOP') { break }
            if ($line -notmatch '^SEND ([0-9]+) ([0-9a-f]{52})$') { throw 'Invalid streaming radio command' }
            $request = $Matches[1]
            $frame = $Matches[2]
            if ($publisher) {
                $pulse.Stop()
                if ([string]$publisher.Status -in @('Created','Waiting','Started')) { $publisher.Stop() }
                $stop = [Diagnostics.Stopwatch]::StartNew()
                while ([string]$publisher.Status -in @('Started','Stopping') -and $stop.ElapsedMilliseconds -lt 150) {
                    Start-Sleep -Milliseconds 15
                }
                $publisher = $null
            }
            try {
                if ([string]$watch.Status -ne 'Started') { throw "BLE watcher status: $($watch.Status)" }
                $publisher = New-KeloPublisher $frame
                Start-KeloPublisher $publisher
                $pulse.Arm($publisher.PSObject.BaseObject, $pubType)
                [Console]::WriteLine("TX $request")
            } catch {
                [Console]::WriteLine("TX_ERROR $request radio_timeout")
            }
        }
    } finally {
        try {
            $pulse.Stop()
            if ($publisher -and [string]$publisher.Status -in @('Created','Waiting','Started')) { $publisher.Stop() }
        } finally {
            $watch.Stop()
            $scan.Detach($watch.PSObject.BaseObject)
        }
    }
    return
}

try {
    $watch.Start()
    Start-Sleep -Milliseconds 500
    foreach ($frame in $queued) {
        $publisher=$null
        try {
            $publisher = New-KeloPublisher $frame
            Start-KeloPublisher $publisher
            $publishers += 'Started'
            Start-Sleep -Milliseconds $txMs
        } catch {
            $publishError=$_.Exception.Message
            break
        } finally {
            if ($publisher) { $publisher.Stop() }
        }
        Start-Sleep -Milliseconds 125
    }
    Start-Sleep -Milliseconds $ListenMs
    [pscustomobject]@{watcher=[string]$watch.Status;publishers=$publishers;publisherError=$publishError;reports=$scan.Reports;target=$scan.Target;invalid=$scan.Invalid;rssi=$scan.LastRssi;samples=@($scan.Samples())}|ConvertTo-Json -Depth 3 -Compress
} finally {
    $watch.Stop()
    $scan.Detach($watch.PSObject.BaseObject)
}
