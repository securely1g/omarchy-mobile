// SPDX-License-Identifier: MIT
import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Quickshell
import Quickshell.Io

ShellRoot {
    id: root
    readonly property string helper: "/usr/bin/omamobile-usb-awake"
    property string saved: ""
    property string writeError: ""

    function refresh() {
        if (!readSetting.running && !writeSetting.running) readSetting.running = true
    }
    function goBack() {
        Quickshell.execDetached(["omarchy-menu", "summon", "setup"])
        Qt.quit()
    }

    Process {
        id: readSetting
        command: [root.helper, "get"]
        stdout: StdioCollector { id: response }
        onExited: function(code) {
            const value = response.text.trim()
            root.saved = code === 0 && (value === "on" || value === "off") ? value : "unavailable"
        }
    }
    Process {
        id: writeSetting
        onExited: function(code) {
            root.writeError = code === 0 ? "" : qsTr("Could not save the change. Check administrator access and try again.")
            root.refresh()
        }
    }
    Component.onCompleted: root.refresh()
    // Show a parent's remote change while this page is open.
    Timer { interval: 5000; repeat: true; running: window.visible; onTriggered: root.refresh() }

    FloatingWindow {
        id: window
        title: qsTr("Power & sleep")
        visible: true
        implicitWidth: 390
        implicitHeight: 540
        color: palette.window
        onVisibleChanged: if (!visible) Qt.quit()
        SystemPalette { id: palette }
        Shortcut { sequence: "Escape"; onActivated: root.goBack() }

        ScrollView {
            anchors.fill: parent
            clip: true
            contentWidth: availableWidth
            ColumnLayout {
                width: parent.width
                spacing: 0
                ColumnLayout {
                    Layout.fillWidth: true
                    Layout.margins: 20
                    spacing: 18
                    Button {
                        text: qsTr("Back")
                        font.pixelSize: 16
                        flat: true
                        Layout.minimumHeight: 48
                        onClicked: root.goBack()
                    }
                    Label {
                        text: window.title
                        font.pixelSize: 30
                        font.weight: Font.DemiBold
                        color: palette.windowText
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 12
                        Label {
                            id: settingLabel
                            text: qsTr("Keep awake when connected to a computer")
                            font.pixelSize: 18
                            font.weight: Font.DemiBold
                            wrapMode: Text.Wrap
                            Layout.fillWidth: true
                        }
                        Switch {
                            id: toggle
                            Accessible.name: settingLabel.text
                            Layout.minimumHeight: 48
                            checked: root.saved === "on"
                            enabled: (root.saved === "on" || root.saved === "off") && !writeSetting.running
                            onClicked: {
                                const requested = checked ? "on" : "off"
                                // Reflect only the value returned by the privileged helper.
                                checked = Qt.binding(function() { return root.saved === "on" })
                                root.writeError = ""
                                writeSetting.command = ["/usr/bin/omamobile-power-settings", "--set", requested]
                                writeSetting.running = true
                            }
                        }
                    }
                    Label {
                        text: root.saved === "on" ? qsTr("On") : root.saved === "off" ? qsTr("Off")
                            : root.saved === "" ? qsTr("Loading…") : qsTr("Setting unavailable")
                        font.pixelSize: 16
                        font.weight: Font.DemiBold
                        Layout.fillWidth: true
                    }
                    Label {
                        text: qsTr("By default, the phone can sleep while connected to a computer. Turn this on to keep it awake for USB data transfers. An active SSH session keeps it awake either way.")
                        font.pixelSize: 16
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                    Label {
                        visible: root.writeError.length > 0
                        text: root.writeError
                        font.pixelSize: 16
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                }
            }
        }
    }
}
