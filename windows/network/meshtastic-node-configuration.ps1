#Requires -Version 7.0
<#
.SYNOPSIS
  Configures a Heltec Mesh Node T1, defaulting to COM11.
.DESCRIPTION
  Requires python with the meshtastic package and the meshtastic CLI.
  Close other clients using the port before running.
  Saves a JSON snapshot before writing, applies settings in one transaction,
  reconnects to verify, then requests an additional reboot through the CLI.
  Backup files contain keys: keep them private and outside repositories.
  Existing PSKs are required for channels 0-2 and are never replaced.
  Channels 3-7, LoRa and MQTT settings are preserved.
  WhatIf opens no connection and writes no files.
.EXAMPLE
  .\meshtastic-node-configuration.ps1 -WhatIf
.EXAMPLE
  .\meshtastic-node-configuration.ps1 -Port COM11
#>
[CmdletBinding(SupportsShouldProcess)]
param(
  [ValidatePattern('^COM[1-9][0-9]*$')]
  [string] $Port = 'COM11',
  [string] $BackupDirectory = (Join-Path $HOME 'MeshtasticBackups')
)

$ErrorActionPreference = 'Stop'

# Native USB Client API: this is separate from the Serial UART module.
# MeshAPP: choose Meshtastic, USB/Serial, and the node's COM port.
# https://github.com/smikme/meshapp/blob/main/README.md
# CLI: meshtastic --port COM11 --info
# https://meshtastic.org/docs/software/python/cli/
# MeshMonitor: a separate USB-to-TCP bridge is required.
# https://meshmonitor.org/configuration/serial-bridge.html
# Windows: see the Windows WSL Setup section of that guide.
#
# Serial module modes (external UART; GPIO 0 means unset):
# DEFAULT is equivalent to SIMPLE: raw data forwarding over LoRa.
# TEXTMSG: send and receive text using an external UART terminal.
# PROTO: Client API for an external UART application.
# Keep override_console_serial_port false for normal USB access.
# https://meshtastic.org/docs/configuration/module/serial/
# Examples (configure external UART pins separately for the board):
# meshtastic --port COM11 --set serial.mode TEXTMSG
# meshtastic --port COM11 --set serial.mode PROTO

$worker = @'
import base64
import copy
import json
import os
from pathlib import Path
import sys
import time

from google.protobuf.json_format import MessageToDict, ParseDict
from meshtastic.serial_interface import SerialInterface


SETTINGS = {
  "local": {
    "device": {
      "buzzer_mode": "DISABLED",
      "led_heartbeat_disabled": True,
      "tzdef": "GMT-3",
    },
    "security": {
      "serial_enabled": True,
      "debug_log_api_enabled": False,
    },
    "power": {"is_power_saving": False},
    "position": {
      "gps_mode": "ENABLED",
      "gps_update_interval": 120,
      "position_broadcast_secs": 3600,
      "position_broadcast_smart_enabled": False,
      "position_flags": 811,
    },
  },
  "module": {
    "external_notification": {"enabled": False},
    "statusmessage": {"node_status": "t.me/meshtastic_moscow"},
    "neighbor_info": {
      "enabled": True,
      "update_interval": 21600,
      "transmit_over_lora": False,
    },
    "serial": {
      "enabled": True,
      "echo": False,
      "rxd": 0,
      "txd": 0,
      "baud": "BAUD_115200",
      "timeout": 0,
      "mode": "DEFAULT",
      "override_console_serial_port": False,
    },
  },
}
CHANNELS = [(0, "", "PRIMARY"), (1, "Ping", "SECONDARY"),
            (2, "Moscow", "SECONDARY")]


def open_radio(port):
  return SerialInterface(devPath=port, timeout=15)


def as_dict(message):
  return MessageToDict(message, preserving_proto_field_name=True)


def prepare(node):
  # Parse every field before any write, rejecting unsupported schemas.
  groups = {"local": copy.deepcopy(node.localConfig),
            "module": copy.deepcopy(node.moduleConfig)}
  for group, sections in SETTINGS.items():
    for section, values in sections.items():
      ParseDict(values, getattr(groups[group], section))
  channels = copy.deepcopy(node.channels)
  aead_supported = bool(channels) and (
    "use_aead" in channels[0].settings.DESCRIPTOR.fields_by_name
  )
  if not aead_supported:
    print("Warning: this Python library cannot set use_aead; preserved.")
  for index, name, role in CHANNELS:
    if index >= len(channels) or not channels[index].settings.psk:
      raise RuntimeError(f"Channel {index} needs an existing PSK; no writes.")
    ch = channels[index]
    ParseDict({
      "index": index,
      "role": role,
      "settings": {
        "channel_num": 0, "name": name, "id": 0,
        "uplink_enabled": True, "downlink_enabled": True,
        "module_settings": {
          "position_precision": 15, "is_muted": index == 1,
        },
      },
    }, ch)
    if aead_supported:
      ch.settings.use_aead = False
  return groups, channels


def backup(node, port, directory):
  directory = Path(directory).expanduser().resolve()
  directory.mkdir(parents=True, exist_ok=True)
  path = directory / f"{port}-{time.time_ns()}-before.json"
  data = {
    "format": "meshtastic-node-snapshot", "version": 1,
    "port": port,
    "node_num": node.iface.myInfo.my_node_num,
    "local_config": as_dict(node.localConfig),
    "module_config": as_dict(node.moduleConfig),
    "channels": [as_dict(ch) for ch in node.channels],
    # Binary copies retain fields unknown to this Python library.
    "protobuf_base64": {
      "local_config": base64.b64encode(
        node.localConfig.SerializeToString()).decode("ascii"),
      "module_config": base64.b64encode(
        node.moduleConfig.SerializeToString()).decode("ascii"),
      "channels": [base64.b64encode(ch.SerializeToString()).decode("ascii")
                   for ch in node.channels],
    },
  }
  # Exclusive creation; no secrets are printed to the terminal.
  fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
  with os.fdopen(fd, "w", encoding="utf-8") as output:
    json.dump(data, output, indent=2)
    output.write("\n")
  print(f"Configuration snapshot: {path}", flush=True)


def verify(node, groups, channels):
  actual = {"local": node.localConfig, "module": node.moduleConfig}
  for group, sections in SETTINGS.items():
    for section, values in sections.items():
      current = getattr(actual[group], section)
      expected = getattr(groups[group], section)
      for field in values:
        got, wanted = getattr(current, field), getattr(expected, field)
        # Firmware may normalize DEFAULT to its SIMPLE equivalent.
        if section == "serial" and field == "mode":
          if got in (0, 1) and wanted == 0:
            continue
        if got != wanted:
          raise RuntimeError(f"Readback mismatch: {section}.{field}")
  if list(node.channels) != list(channels):
    raise RuntimeError("Channel readback mismatch (including preserved PSKs).")


def main(port, directory):
  radio = open_radio(port)
  try:
    node = radio.localNode
    node_num = radio.myInfo.my_node_num
    groups, channels = prepare(node)
    backup(node, port, directory)
    node.beginSettingsTransaction()
    for group, sections in SETTINGS.items():
      target = node.localConfig if group == "local" else node.moduleConfig
      for section in sections:
        getattr(target, section).CopyFrom(getattr(groups[group], section))
        node.writeConfig(section)
    for index, _, _ in CHANNELS:
      node.channels[index].CopyFrom(channels[index])
      node.writeChannel(index)
    node.commitSettingsTransaction()
    time.sleep(2)
  finally:
    radio.close()

  # Retry reads only. A failed write is never silently repeated.
  for attempt in range(1, 11):
    time.sleep(3)
    radio = None
    try:
      radio = open_radio(port)
      if radio.myInfo.my_node_num != node_num:
        raise RuntimeError("A different node appeared on the selected port.")
      verify(radio.localNode, groups, channels)
      print("Verified all requested settings and preserved channel keys.")
      return
    except Exception:
      if attempt == 10:
        raise
      print(f"Readback not ready ({attempt}/10).", flush=True)
    finally:
      if radio is not None:
        radio.close()


if __name__ == "__main__":
  try:
    main(sys.argv[1], sys.argv[2])
  except Exception as error:
    print(f"Configuration failed: {error}", file=sys.stderr)
    sys.exit(1)
'@

$action = 'Back up and configure T1: silent mode, Moscow timezone, GPS ' +
  '(120s update, 3600s broadcast, flags 811), USB API, Serial DEFAULT, ' +
  'Neighbor Info (21600s, no LoRa), status and channels 0-2; verify/reboot'
if (-not $PSCmdlet.ShouldProcess($Port, $action)) { return }

$python = Get-Command python -CommandType Application -ErrorAction Stop
$cli = Get-Command meshtastic -CommandType Application -ErrorAction Stop
& $python.Source -c $worker $Port $BackupDirectory
if ($LASTEXITCODE -ne 0) {
  throw 'Configuration or verification failed. See the error above.'
}

# Explicit final reboot requested after successful readback.
Write-Host "Rebooting $Port..."
& $cli.Source --port $Port --reboot
if ($LASTEXITCODE -ne 0) {
  throw "Meshtastic reboot failed (exit $LASTEXITCODE)."
}
