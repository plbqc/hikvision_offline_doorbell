# hikvision_offline_doorbell

First, this project would not have been possible without hikfw.py from https://github.com/renaudallard/hikvision_r2_firmware
Also go2rtc: https://github.com/AlexxIT/go2rtc

Doorbells models DS-HD1, CS-DB1, HSDB2A from Hikvision, EZVIZ, RCA, LaCie normally cannot do Two-Way audio without mobile apps like EZViz and such. These scripts and firmware updates permit the doorbells to be fully offline if wantted. You can still have your doorbell online and use these scripts.

needed:
- go2rtc
- Home Assitant
- WebRTC integration
- scripts and beacon injection from the build_doorbell_firmware.py to send press button

You will have to modify snapshot_visitor.sh script to put your Doorbell password in it.

For now, refers to the header of each py files if you want to test it.

Be sure to use validate_dav.py script to validate your new firmware against the stock firmware to ensure validity

# Home Assistant
NOTE:  My installation is baremetal, don't contact me on how to setup it with docker.

in configuration.yaml, add your go2rtc config:
```yaml
go2rtc:
  url: http://127.0.0.1:1984

# if your media dir is not set
homeassistant:
  media_dirs:
    local: /opt/data/homeassistant/.homeassistant/media

# shell script to take picture snapshot of visitors when they press the button
shell_command:
  doorbell_snapshot: /opt/data/hikvision/snapshot_visitor.sh
```
in your automations.yaml:
```yaml
- id: doorbell_pressed
  alias: Doorbell pressed
  trigger:
  - platform: webhook
    webhook_id: <name_of_your_webhook>
    allowed_methods:
    - POST
    local_only: true
  action:
  - service: shell_command.doorbell_snapshot
  - service: notify.mobile_app_your_phone
    data:
      title: Doorbell
      message: Someone is at the door
      data:
        tag: doorbell
        attachment:
          url: /local/doorbell/funnyrandompeople.jpg
          content-type: jpeg
          hide-thumbnail: false
        # example url: /something/webrtc
        url: <short_link_of_your_dashboard_with_webrtc_card>
        push:
          interruption-level: time-sensitive
```
in your WebRTC card (change feed name accordingly to your go2rtc.yaml server file):
```yaml
type: custom:webrtc-camera
ui: true
muted: false
autoplay: true
poster: https://home-assistant.io/images/cast/splash.png
background: true
audio: true
streams:
  - url: doorbell_main
    name: Watch
    mode: webrtc/tcp
    media: video,audio
  - url: doorbell_main
    name: Talk
    mode: webrtc/tcp
    media: video,audio,microphone
```
# Script that needs to run as a service
doorbell_udp_relay.py

example command line:
`/opt/local/bin/python3 -u /opt/data/hikvision/doorbell_udp_relay.py --listen 10.0.1.2:4000  --expect DOORBELL_PRESS --webhook http://10.0.1.2:8123/api/webhook/<name_of_your_webhook>` 

same webhook_id you configured in Home Assistant

This will receive the doorbell pressed event from the doorbell and redirect it to Home Assistant (or anything else)
