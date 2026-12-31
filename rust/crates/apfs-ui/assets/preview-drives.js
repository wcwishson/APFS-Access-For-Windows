// Made by a test of src/drives.rs, for the preview only.
window.apfsSamples = {
  "dialogs": {
    "add": {
      "close": "Cancel",
      "confirm": "Add",
      "danger": false,
      "fields": [
        {
          "hint": "Shown in File Explorer and on a Mac. You can change it later.",
          "key": "name",
          "label": "Name of the new volume",
          "value": "Untitled"
        },
        {
          "hint": "APFS is right for almost everybody. With Case-sensitive, “Photo” and “photo” can be two different files.",
          "key": "case",
          "label": "Format",
          "options": [
            [
              "",
              "APFS"
            ],
            [
              "on",
              "APFS (Case-sensitive)"
            ]
          ],
          "value": ""
        },
        {
          "hint": "Leave empty for no limit. The volume can then use all the free space in the container, which it shares with the other volumes.",
          "key": "limit",
          "label": "Quota Size (optional)",
          "units": [
            "MB",
            "GB",
            "TB"
          ],
          "value": ""
        }
      ],
      "icon": "add",
      "id": "add",
      "stays": true,
      "text": "The new volume shares the 185.0 GB of free space with the others. The volumes are unmounted for a few seconds, so close files on them first.",
      "title": "Add a volume to “Samsung Portable SSD T7”?"
    },
    "bad": {
      "icon": "check",
      "id": "work-\\\\.\\PhysicalDrive2",
      "progress": {
        "buttons": [
          {
            "accent": true,
            "id": "drive-done\u001f\\\\.\\PhysicalDrive2",
            "label": "Done"
          }
        ],
        "findings": [
          [
            "Red",
            "Work: /Holiday/2019/beach.mov",
            "The contents of this file are damaged."
          ],
          [
            "Yellow",
            "Work",
            "Lost space: 12.0 MB (places: 3) of the drive are marked as used, but belong to nothing. No file is affected."
          ]
        ],
        "log": [
          "Getting ready to check the drive…",
          "Checking how the space is used…",
          "Checking the files and folders of 'Work'…"
        ],
        "more": "and 3 more",
        "palette": "Red",
        "percent": null,
        "running": false,
        "text": "Problems found. Copy important files to another drive, then erase this one."
      },
      "title": "Check of “Samsung Portable SSD T7”"
    },
    "check": {
      "close": "Cancel",
      "confirm": "Check",
      "danger": false,
      "fields": [
        {
          "check": true,
          "hint": "Finds files whose contents were damaged. It reads everything on the drive, which can take hours.",
          "key": "files",
          "label": "Also read every file (takes much longer)",
          "value": ""
        }
      ],
      "icon": "check",
      "id": "check",
      "stays": true,
      "text": "APFS Access looks for damage on the whole drive. It only looks and repairs nothing. The volumes are unmounted for the check and come back afterwards, so close files on them first.",
      "title": "Check “Samsung Portable SSD T7”?"
    },
    "delete": {
      "close": "Cancel",
      "confirm": "Delete",
      "danger": true,
      "fields": [
        {
          "key": "name",
          "label": "To confirm, type the name of the volume: Photos",
          "must": "Photos",
          "value": ""
        }
      ],
      "icon": "delete",
      "id": "delete",
      "stays": true,
      "text": "The volume and everything on it, 111.0 GB of files, are permanently deleted and cannot be brought back. The other volumes stay as they are.",
      "title": "Delete the volume “Photos”?"
    },
    "erase": {
      "close": "Cancel",
      "confirm": "Erase",
      "danger": true,
      "fields": [
        {
          "hint": "Shown in File Explorer and on a Mac. You can change it later.",
          "key": "names",
          "label": "Name of the new volume",
          "list": "Add another volume",
          "value": "Work"
        },
        {
          "hint": "APFS is right for almost everybody. With Case-sensitive, “Photo” and “photo” can be two different files.",
          "key": "case",
          "label": "Format",
          "options": [
            [
              "",
              "APFS"
            ],
            [
              "on",
              "APFS (Case-sensitive)"
            ]
          ],
          "value": ""
        },
        {
          "key": "name",
          "label": "To confirm, type the name of the drive: Samsung Portable SSD T7",
          "must": "Samsung Portable SSD T7",
          "value": ""
        }
      ],
      "icon": "erase",
      "id": "erase",
      "stays": true,
      "text": "Everything on this USB drive of 931.0 GB is permanently deleted and cannot be brought back:\n• Work (E:): 180.0 GB of files\n• Photos (F:): 111.0 GB of files\n• Time Machine: 18.0 GB of files\n• EFI: a part of 200.0 MB",
      "title": "Erase “Samsung Portable SSD T7”?"
    },
    "good": {
      "icon": "check",
      "id": "work-\\\\.\\PhysicalDrive2",
      "progress": {
        "buttons": [
          {
            "accent": true,
            "id": "drive-done\u001f\\\\.\\PhysicalDrive2",
            "label": "Done"
          }
        ],
        "findings": [],
        "log": [
          "Getting ready to check the drive…",
          "Checking how the space is used…",
          "Checking the files and folders of 'Work'…"
        ],
        "more": null,
        "palette": "Green",
        "percent": null,
        "running": false,
        "text": "No problems found. 48,112 files and folders checked."
      },
      "title": "Check of “Samsung Portable SSD T7”"
    },
    "info": {
      "close": "Cancel",
      "confirm": null,
      "facts": [
        [
          "Volume",
          "Photos"
        ],
        [
          "Format",
          "APFS"
        ],
        [
          "Mount point",
          "F:\\"
        ],
        [
          "Used",
          "111.0 GB (119185342464 bytes)"
        ],
        [
          "Quota Size",
          "200.0 GB (214748364800 bytes)"
        ],
        [
          "Container size",
          "500.0 GB (536870912000 bytes)"
        ],
        [
          "Container free",
          "185.0 GB (198642237440 bytes)"
        ],
        [
          "Container starts at",
          "200.0 MB (209735680 bytes)"
        ],
        [
          "Container UUID",
          "11111111-aaaa"
        ],
        [
          "Drive",
          "Samsung Portable SSD T7"
        ],
        [
          "Drive size",
          "931.0 GB (999653638144 bytes)"
        ],
        [
          "Connection",
          "USB"
        ],
        [
          "Partition map",
          "GUID Partition Map"
        ],
        [
          "Serial number",
          "S5T7NS0R1"
        ],
        [
          "Device",
          "\\\\.\\PhysicalDrive2"
        ],
        [
          "Access",
          "Read and write"
        ],
        [
          "Writing",
          "enabled (Disabled)"
        ],
        [
          "Safety",
          "PilotReadWrite"
        ],
        [
          "Recovery",
          "not needed"
        ],
        [
          "Unsaved changes",
          "0"
        ],
        [
          "Last commit",
          "none"
        ],
        [
          "Volume UUID",
          "none"
        ],
        [
          "Volume ID",
          "Photos"
        ],
        [
          "Device ID",
          "\\\\.\\PhysicalDrive2"
        ]
      ],
      "fields": [],
      "icon": "info",
      "id": "info",
      "text": "",
      "title": "Photos"
    },
    "limit": {
      "close": "Cancel",
      "confirm": "OK",
      "danger": false,
      "fields": [
        {
          "hint": "Leave empty for no limit. The volume can then use all the free space in the container, which it shares with the other volumes.",
          "key": "limit",
          "label": "Quota Size",
          "units": [
            "MB",
            "GB",
            "TB"
          ],
          "value": "200.0 GB"
        }
      ],
      "icon": "limit",
      "id": "limit",
      "stays": false,
      "text": "The volumes of a container share its space. A limit keeps this one from using more than its part.",
      "title": "Quota size of “Photos”"
    },
    "report": {
      "close": "Cancel",
      "confirm": "Copy",
      "danger": false,
      "fields": [],
      "id": "report",
      "report": "APFS Access 2.0.1\nWindows 11\n\nDrive 1: USB, 128 GB",
      "text": "This is all that is copied.",
      "title": "Copy this problem report?"
    },
    "resize": {
      "close": "Cancel",
      "confirm": "Apply",
      "danger": false,
      "fields": [
        {
          "key": "size",
          "label": "Size",
          "resize": {
            "first": 998579896320,
            "least": 343597383680,
            "most": 998579896320,
            "name": "Container",
            "now": 536870912000,
            "others": [
              [
                20480,
                209715200
              ]
            ],
            "start": 209735680,
            "total": 999653638144,
            "volumes": "“Work”, “Photos”, “Time Machine”"
          },
          "value": ""
        }
      ],
      "icon": "resize",
      "id": "resize",
      "stays": true,
      "text": "Drag the handle or enter a size. The volumes are unmounted for a few seconds, so close files on them first.",
      "title": "Resize “Container” on Samsung Portable SSD T7?"
    },
    "running": {
      "icon": "check",
      "id": "work-\\\\.\\PhysicalDrive2",
      "progress": {
        "buttons": [
          {
            "accent": false,
            "id": "drive-hide\u001f\\\\.\\PhysicalDrive2",
            "label": "Hide"
          },
          {
            "accent": false,
            "id": "drive-cancel\u001f\\\\.\\PhysicalDrive2",
            "label": "Stop"
          }
        ],
        "findings": [],
        "log": [
          "Getting ready to check the drive…",
          "Checking how the space is used…",
          "Checking the files and folders of 'Work'…"
        ],
        "more": null,
        "palette": "Blue",
        "percent": 62,
        "running": true,
        "text": "Checking the files and folders of 'Work'…"
      },
      "title": "Checking “Samsung Portable SSD T7”"
    },
    "snapshots": {
      "close": "Cancel",
      "confirm": "Take Snapshot",
      "danger": false,
      "fields": [
        {
          "hint": "So that you find the right one later",
          "key": "name",
          "label": "Name of a new snapshot",
          "value": "2026-12-24 09.15"
        }
      ],
      "icon": "snapshot",
      "id": "snapshots",
      "rows": [
        {
          "actions": [
            {
              "id": "o",
              "label": "Open"
            },
            {
              "id": "d",
              "label": "Delete"
            }
          ],
          "time": 1797000000000,
          "title": "Before the trip"
        },
        {
          "actions": [
            {
              "id": "o",
              "label": "Open"
            },
            {
              "id": "d",
              "label": "Delete"
            }
          ],
          "time": 1798000000000,
          "title": "2026-12-23 18.40"
        }
      ],
      "stays": true,
      "text": "A snapshot keeps all files as they are at that time and takes space only for what changes later. The volumes are unmounted for a few seconds to take one.",
      "title": "Snapshots of “Photos”"
    },
    "unlock": {
      "close": "Cancel",
      "confirm": "Unlock",
      "danger": false,
      "fields": [
        {
          "hint": "The one that was set on the Mac",
          "key": "password",
          "label": "Password",
          "secret": true,
          "value": ""
        }
      ],
      "id": "unlock",
      "text": "The password is only used to open it. It is not saved.",
      "title": "Unlock Secret.dmg"
    }
  },
  "diskImages": [
    {
      "disabled": false,
      "id": "open-image",
      "label": "Open encrypted image…",
      "tip": "Choose an image file from a Mac that is locked with a password"
    }
  ],
  "drives": [
    {
      "actions": [
        {
          "id": "mount-all\u001f\\\\.\\PhysicalDrive2",
          "label": "Mount all",
          "tooltip": "Mounts every volume here that is not mounted yet"
        },
        {
          "id": "eject-device\u001f\\\\.\\PhysicalDrive2",
          "label": "Eject drive",
          "tooltip": "Finishes saving and disconnects every volume, so that you can unplug the drive"
        }
      ],
      "bar": [
        [
          "other",
          "EFI",
          "200.0 MB",
          0.00020978786681137058
        ],
        [
          "v0",
          "Container",
          "500.0 GB",
          0.5370569390371087
        ],
        [
          "unused",
          "Not used",
          "430.8 GB",
          0.4627332730960799
        ]
      ],
      "capacity": "931.0 GB",
      "cards": [
        {
          "ejectId": "eject\u001f\\\\.\\PhysicalDrive2\u001fWork",
          "key": "Work",
          "letter": "E",
          "letterId": null,
          "locks": false,
          "menu": [
            {
              "disabled": false,
              "id": "mount-ro\u001f\\\\.\\PhysicalDrive2\u001fWork",
              "label": "Mount again read-only",
              "tip": "Protects the files from being changed until you allow it again"
            },
            {
              "disabled": true,
              "id": "letter\u001f\\\\.\\PhysicalDrive2\u001fWork",
              "label": "Change drive letter…",
              "reason": "This volume has no letter of its own that could be saved.",
              "tip": "The letter this volume gets in File Explorer"
            }
          ],
          "openId": "open\u001f\\\\.\\PhysicalDrive2\u001fWork",
          "palette": "Green",
          "primary": null,
          "reconnecting": false,
          "space": null,
          "stateText": "Healthy read/write",
          "summary": "Full read/write access is available.",
          "title": "Work"
        },
        {
          "ejectId": "eject\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
          "key": "Photos",
          "letter": "F",
          "letterId": null,
          "locks": false,
          "menu": [
            {
              "disabled": false,
              "id": "mount-ro\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
              "label": "Mount again read-only",
              "tip": "Protects the files from being changed until you allow it again"
            },
            {
              "disabled": true,
              "id": "letter\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
              "label": "Change drive letter…",
              "reason": "This volume has no letter of its own that could be saved.",
              "tip": "The letter this volume gets in File Explorer"
            }
          ],
          "openId": "open\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
          "palette": "Green",
          "primary": null,
          "reconnecting": false,
          "space": null,
          "stateText": "Healthy read/write",
          "summary": "Full read/write access is available.",
          "title": "Photos"
        },
        {
          "ejectId": null,
          "key": "Time Machine",
          "letter": null,
          "letterId": null,
          "locks": false,
          "menu": [
            {
              "disabled": false,
              "id": "mount-ro\u001f\\\\.\\PhysicalDrive2\u001fTime Machine",
              "label": "Mount read-only",
              "tip": "Files can be opened and copied, but not changed"
            },
            {
              "disabled": true,
              "id": "letter\u001f\\\\.\\PhysicalDrive2\u001fTime Machine",
              "label": "Change drive letter…",
              "reason": "This volume has no letter of its own that could be saved.",
              "tip": "The letter this volume gets in File Explorer"
            }
          ],
          "openId": null,
          "palette": "Gray",
          "primary": {
            "accent": true,
            "id": "mount\u001f\\\\.\\PhysicalDrive2\u001fTime Machine",
            "label": "Mount",
            "tooltip": "Makes the files available in File Explorer"
          },
          "reconnecting": false,
          "space": null,
          "stateText": "Not mounted",
          "summary": "The APFS volume is not mounted.",
          "title": "Time Machine"
        }
      ],
      "children": [
        {
          "actions": [
            {
              "id": "mount-all\u001f\\\\.\\PhysicalDrive2\u001f11111111-aaaa",
              "label": "Mount all",
              "tooltip": "Mounts every volume here that is not mounted yet"
            },
            {
              "id": "eject-all\u001f\\\\.\\PhysicalDrive2\u001f11111111-aaaa",
              "label": "Eject container",
              "tooltip": "Finishes saving and disconnects every volume in this container"
            }
          ],
          "bar": [
            [
              "v0",
              "Work",
              "180.0 GB",
              0.36
            ],
            [
              "v1",
              "Photos",
              "111.0 GB",
              0.222
            ],
            [
              "v2",
              "Time Machine",
              "18.0 GB",
              0.036
            ],
            [
              "other",
              "APFS itself",
              "6.0 GB",
              0.012
            ],
            [
              "free",
              "Free",
              "185.0 GB",
              0.37
            ]
          ],
          "capacity": "500.0 GB",
          "cards": [
            {
              "ejectId": "eject\u001f\\\\.\\PhysicalDrive2\u001fWork",
              "key": "Work",
              "letter": "E",
              "letterId": null,
              "locks": false,
              "menu": [
                {
                  "disabled": false,
                  "id": "mount-ro\u001f\\\\.\\PhysicalDrive2\u001fWork",
                  "label": "Mount again read-only",
                  "tip": "Protects the files from being changed until you allow it again"
                },
                {
                  "disabled": true,
                  "id": "letter\u001f\\\\.\\PhysicalDrive2\u001fWork",
                  "label": "Change drive letter…",
                  "reason": "This volume has no letter of its own that could be saved.",
                  "tip": "The letter this volume gets in File Explorer"
                }
              ],
              "openId": "open\u001f\\\\.\\PhysicalDrive2\u001fWork",
              "palette": "Green",
              "primary": null,
              "reconnecting": false,
              "space": null,
              "stateText": "Healthy read/write",
              "summary": "Full read/write access is available.",
              "title": "Work"
            },
            {
              "ejectId": "eject\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
              "key": "Photos",
              "letter": "F",
              "letterId": null,
              "locks": false,
              "menu": [
                {
                  "disabled": false,
                  "id": "mount-ro\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
                  "label": "Mount again read-only",
                  "tip": "Protects the files from being changed until you allow it again"
                },
                {
                  "disabled": true,
                  "id": "letter\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
                  "label": "Change drive letter…",
                  "reason": "This volume has no letter of its own that could be saved.",
                  "tip": "The letter this volume gets in File Explorer"
                }
              ],
              "openId": "open\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
              "palette": "Green",
              "primary": null,
              "reconnecting": false,
              "space": null,
              "stateText": "Healthy read/write",
              "summary": "Full read/write access is available.",
              "title": "Photos"
            },
            {
              "ejectId": null,
              "key": "Time Machine",
              "letter": null,
              "letterId": null,
              "locks": false,
              "menu": [
                {
                  "disabled": false,
                  "id": "mount-ro\u001f\\\\.\\PhysicalDrive2\u001fTime Machine",
                  "label": "Mount read-only",
                  "tip": "Files can be opened and copied, but not changed"
                },
                {
                  "disabled": true,
                  "id": "letter\u001f\\\\.\\PhysicalDrive2\u001fTime Machine",
                  "label": "Change drive letter…",
                  "reason": "This volume has no letter of its own that could be saved.",
                  "tip": "The letter this volume gets in File Explorer"
                }
              ],
              "openId": null,
              "palette": "Gray",
              "primary": {
                "accent": true,
                "id": "mount\u001f\\\\.\\PhysicalDrive2\u001fTime Machine",
                "label": "Mount",
                "tooltip": "Makes the files available in File Explorer"
              },
              "reconnecting": false,
              "space": null,
              "stateText": "Not mounted",
              "summary": "The APFS volume is not mounted.",
              "title": "Time Machine"
            }
          ],
          "children": [
            {
              "actions": [],
              "bar": [
                [
                  "v0",
                  "Work",
                  "180.0 GB",
                  0.36
                ],
                [
                  "muted",
                  "Other volumes",
                  "129.0 GB",
                  0.258
                ],
                [
                  "other",
                  "APFS itself",
                  "6.0 GB",
                  0.012
                ],
                [
                  "free",
                  "Free",
                  "185.0 GB",
                  0.37
                ]
              ],
              "capacity": "500.0 GB",
              "cards": [
                {
                  "ejectId": "eject\u001f\\\\.\\PhysicalDrive2\u001fWork",
                  "key": "Work",
                  "letter": "E",
                  "letterId": null,
                  "locks": false,
                  "menu": [
                    {
                      "disabled": false,
                      "id": "mount-ro\u001f\\\\.\\PhysicalDrive2\u001fWork",
                      "label": "Mount again read-only",
                      "tip": "Protects the files from being changed until you allow it again"
                    },
                    {
                      "disabled": true,
                      "id": "letter\u001f\\\\.\\PhysicalDrive2\u001fWork",
                      "label": "Change drive letter…",
                      "reason": "This volume has no letter of its own that could be saved.",
                      "tip": "The letter this volume gets in File Explorer"
                    }
                  ],
                  "openId": "open\u001f\\\\.\\PhysicalDrive2\u001fWork",
                  "palette": "Green",
                  "primary": null,
                  "reconnecting": false,
                  "space": null,
                  "stateText": "Healthy read/write",
                  "summary": "Full read/write access is available.",
                  "title": "Work"
                }
              ],
              "children": [],
              "drive": "\\\\.\\PhysicalDrive2",
              "ejectId": "eject\u001f\\\\.\\PhysicalDrive2\u001fWork",
              "facts": [
                [
                  "Mount Point",
                  "E:"
                ],
                [
                  "Type",
                  "APFS"
                ],
                [
                  "Capacity",
                  "500.0 GB"
                ],
                [
                  "Available",
                  "185.0 GB"
                ],
                [
                  "Used",
                  "180.0 GB"
                ],
                [
                  "Quota Size",
                  "None"
                ],
                [
                  "Connection",
                  "USB"
                ],
                [
                  "Device",
                  "Disk 2"
                ]
              ],
              "holds": "SHARED BY 3 VOLUMES",
              "icon": "volume",
              "isGrey": false,
              "isMounted": true,
              "job": null,
              "key": "Work",
              "name": "Work",
              "note": null,
              "openId": "open\u001f\\\\.\\PhysicalDrive2\u001fWork",
              "subtitle": "APFS Volume · APFS",
              "tools": [
                {
                  "icon": "add",
                  "label": "Add Volume",
                  "reason": "Select a container first."
                },
                {
                  "icon": "delete",
                  "id": "drive-delete\u001f\\\\.\\PhysicalDrive2\u001fWork",
                  "label": "Delete Volume",
                  "tip": "Deletes this volume and everything on it. It asks first."
                },
                {
                  "icon": "erase",
                  "label": "Erase",
                  "reason": "Only a whole drive can be erased. Select the drive first."
                },
                {
                  "icon": "resize",
                  "label": "Resize",
                  "reason": "Volumes share the space of their container. Select the container, or set a quota size."
                },
                {
                  "icon": "rename",
                  "id": "rename\u001f\\\\.\\PhysicalDrive2\u001fWork",
                  "label": "Rename",
                  "tip": "Gives this volume another name"
                },
                {
                  "icon": "limit",
                  "id": "limit\u001f\\\\.\\PhysicalDrive2\u001fWork",
                  "label": "Quota Size",
                  "tip": "Sets how much space this volume may use at most"
                },
                {
                  "icon": "snapshot",
                  "id": "snapshots\u001f\\\\.\\PhysicalDrive2\u001fWork",
                  "label": "Snapshots",
                  "tip": "Keeps all files as they are now, to look at them later"
                },
                {
                  "icon": "check",
                  "label": "Check",
                  "reason": "Check looks at the whole drive. Select the drive first."
                },
                {
                  "icon": "info",
                  "id": "drive-info\u001f\\\\.\\PhysicalDrive2\u001fWork",
                  "label": "Info",
                  "tip": "Shows everything that is known about it"
                }
              ]
            },
            {
              "actions": [],
              "bar": [
                [
                  "v1",
                  "Photos",
                  "111.0 GB",
                  0.222
                ],
                [
                  "muted",
                  "Other volumes",
                  "198.0 GB",
                  0.396
                ],
                [
                  "other",
                  "APFS itself",
                  "6.0 GB",
                  0.012
                ],
                [
                  "free",
                  "Free",
                  "185.0 GB",
                  0.37
                ]
              ],
              "capacity": "500.0 GB",
              "cards": [
                {
                  "ejectId": "eject\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
                  "key": "Photos",
                  "letter": "F",
                  "letterId": null,
                  "locks": false,
                  "menu": [
                    {
                      "disabled": false,
                      "id": "mount-ro\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
                      "label": "Mount again read-only",
                      "tip": "Protects the files from being changed until you allow it again"
                    },
                    {
                      "disabled": true,
                      "id": "letter\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
                      "label": "Change drive letter…",
                      "reason": "This volume has no letter of its own that could be saved.",
                      "tip": "The letter this volume gets in File Explorer"
                    }
                  ],
                  "openId": "open\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
                  "palette": "Green",
                  "primary": null,
                  "reconnecting": false,
                  "space": null,
                  "stateText": "Healthy read/write",
                  "summary": "Full read/write access is available.",
                  "title": "Photos"
                }
              ],
              "children": [],
              "drive": "\\\\.\\PhysicalDrive2",
              "ejectId": "eject\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
              "facts": [
                [
                  "Mount Point",
                  "F:"
                ],
                [
                  "Type",
                  "APFS"
                ],
                [
                  "Capacity",
                  "500.0 GB"
                ],
                [
                  "Available",
                  "89.0 GB"
                ],
                [
                  "Used",
                  "111.0 GB"
                ],
                [
                  "Quota Size",
                  "200.0 GB"
                ],
                [
                  "Connection",
                  "USB"
                ],
                [
                  "Device",
                  "Disk 2"
                ]
              ],
              "holds": "SHARED BY 3 VOLUMES",
              "icon": "volume",
              "isGrey": false,
              "isMounted": true,
              "job": null,
              "key": "Photos",
              "name": "Photos",
              "note": null,
              "openId": "open\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
              "subtitle": "APFS Volume · APFS",
              "tools": [
                {
                  "icon": "add",
                  "label": "Add Volume",
                  "reason": "Select a container first."
                },
                {
                  "icon": "delete",
                  "id": "drive-delete\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
                  "label": "Delete Volume",
                  "tip": "Deletes this volume and everything on it. It asks first."
                },
                {
                  "icon": "erase",
                  "label": "Erase",
                  "reason": "Only a whole drive can be erased. Select the drive first."
                },
                {
                  "icon": "resize",
                  "label": "Resize",
                  "reason": "Volumes share the space of their container. Select the container, or set a quota size."
                },
                {
                  "icon": "rename",
                  "id": "rename\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
                  "label": "Rename",
                  "tip": "Gives this volume another name"
                },
                {
                  "icon": "limit",
                  "id": "limit\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
                  "label": "Quota Size",
                  "tip": "Sets how much space this volume may use at most"
                },
                {
                  "icon": "snapshot",
                  "id": "snapshots\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
                  "label": "Snapshots",
                  "tip": "Keeps all files as they are now, to look at them later"
                },
                {
                  "icon": "check",
                  "label": "Check",
                  "reason": "Check looks at the whole drive. Select the drive first."
                },
                {
                  "icon": "info",
                  "id": "drive-info\u001f\\\\.\\PhysicalDrive2\u001fPhotos",
                  "label": "Info",
                  "tip": "Shows everything that is known about it"
                }
              ]
            },
            {
              "actions": [],
              "bar": [
                [
                  "v2",
                  "Time Machine",
                  "18.0 GB",
                  0.036
                ],
                [
                  "muted",
                  "Other volumes",
                  "291.0 GB",
                  0.582
                ],
                [
                  "other",
                  "APFS itself",
                  "6.0 GB",
                  0.012
                ],
                [
                  "free",
                  "Free",
                  "185.0 GB",
                  0.37
                ]
              ],
              "capacity": "500.0 GB",
              "cards": [
                {
                  "ejectId": null,
                  "key": "Time Machine",
                  "letter": null,
                  "letterId": null,
                  "locks": false,
                  "menu": [
                    {
                      "disabled": false,
                      "id": "mount-ro\u001f\\\\.\\PhysicalDrive2\u001fTime Machine",
                      "label": "Mount read-only",
                      "tip": "Files can be opened and copied, but not changed"
                    },
                    {
                      "disabled": true,
                      "id": "letter\u001f\\\\.\\PhysicalDrive2\u001fTime Machine",
                      "label": "Change drive letter…",
                      "reason": "This volume has no letter of its own that could be saved.",
                      "tip": "The letter this volume gets in File Explorer"
                    }
                  ],
                  "openId": null,
                  "palette": "Gray",
                  "primary": {
                    "accent": true,
                    "id": "mount\u001f\\\\.\\PhysicalDrive2\u001fTime Machine",
                    "label": "Mount",
                    "tooltip": "Makes the files available in File Explorer"
                  },
                  "reconnecting": false,
                  "space": null,
                  "stateText": "Not mounted",
                  "summary": "The APFS volume is not mounted.",
                  "title": "Time Machine"
                }
              ],
              "children": [],
              "drive": "\\\\.\\PhysicalDrive2",
              "ejectId": null,
              "facts": [
                [
                  "Mount Point",
                  "Not mounted"
                ],
                [
                  "Type",
                  "APFS (Case-sensitive)"
                ],
                [
                  "Capacity",
                  "500.0 GB"
                ],
                [
                  "Available",
                  "185.0 GB"
                ],
                [
                  "Used",
                  "18.0 GB"
                ],
                [
                  "Quota Size",
                  "None"
                ],
                [
                  "Connection",
                  "USB"
                ],
                [
                  "Device",
                  "Disk 2"
                ]
              ],
              "holds": "SHARED BY 3 VOLUMES",
              "icon": "volume",
              "isGrey": false,
              "isMounted": false,
              "job": null,
              "key": "Time Machine",
              "name": "Time Machine",
              "note": null,
              "openId": null,
              "subtitle": "APFS Volume · APFS (Case-sensitive)",
              "tools": [
                {
                  "icon": "add",
                  "label": "Add Volume",
                  "reason": "Select a container first."
                },
                {
                  "icon": "delete",
                  "id": "drive-delete\u001f\\\\.\\PhysicalDrive2\u001fTime Machine",
                  "label": "Delete Volume",
                  "tip": "Deletes this volume and everything on it. It asks first."
                },
                {
                  "icon": "erase",
                  "label": "Erase",
                  "reason": "Only a whole drive can be erased. Select the drive first."
                },
                {
                  "icon": "resize",
                  "label": "Resize",
                  "reason": "Volumes share the space of their container. Select the container, or set a quota size."
                },
                {
                  "icon": "rename",
                  "id": "rename\u001f\\\\.\\PhysicalDrive2\u001fTime Machine",
                  "label": "Rename",
                  "tip": "Gives this volume another name"
                },
                {
                  "icon": "limit",
                  "id": "limit\u001f\\\\.\\PhysicalDrive2\u001fTime Machine",
                  "label": "Quota Size",
                  "tip": "Sets how much space this volume may use at most"
                },
                {
                  "icon": "snapshot",
                  "id": "snapshots\u001f\\\\.\\PhysicalDrive2\u001fTime Machine",
                  "label": "Snapshots",
                  "tip": "Keeps all files as they are now, to look at them later"
                },
                {
                  "icon": "check",
                  "label": "Check",
                  "reason": "Check looks at the whole drive. Select the drive first."
                },
                {
                  "icon": "info",
                  "id": "drive-info\u001f\\\\.\\PhysicalDrive2\u001fTime Machine",
                  "label": "Info",
                  "tip": "Shows everything that is known about it"
                }
              ]
            }
          ],
          "drive": "\\\\.\\PhysicalDrive2",
          "ejectId": "eject-all\u001f\\\\.\\PhysicalDrive2\u001f11111111-aaaa",
          "facts": [
            [
              "Type",
              "APFS Container"
            ],
            [
              "Capacity",
              "500.0 GB"
            ],
            [
              "Volumes",
              "3"
            ],
            [
              "Available",
              "185.0 GB"
            ],
            [
              "Connection",
              "USB"
            ],
            [
              "Used",
              "315.0 GB"
            ],
            [
              "Device",
              "Disk 2"
            ],
            [
              "Can grow to",
              "930.0 GB"
            ]
          ],
          "holds": "SHARED BY 3 VOLUMES",
          "icon": "container",
          "isGrey": false,
          "job": null,
          "key": "11111111-aaaa",
          "name": "Container",
          "note": null,
          "subtitle": "APFS Container on Samsung Portable SSD T7",
          "tools": [
            {
              "icon": "add",
              "id": "drive-add\u001f\\\\.\\PhysicalDrive2\u001f11111111-aaaa",
              "label": "Add Volume",
              "tip": "Makes another volume, which shares the space of this container"
            },
            {
              "icon": "delete",
              "label": "Delete Volume",
              "reason": "Select a volume first."
            },
            {
              "icon": "erase",
              "label": "Erase",
              "reason": "Only a whole drive can be erased. Select the drive first."
            },
            {
              "icon": "resize",
              "id": "drive-resize\u001f\\\\.\\PhysicalDrive2\u001f11111111-aaaa",
              "label": "Resize",
              "tip": "Makes this container larger or smaller. All files stay."
            },
            {
              "icon": "rename",
              "label": "Rename",
              "reason": "A container has no name. Select a volume to rename it."
            },
            {
              "icon": "limit",
              "label": "Quota Size",
              "reason": "Resize changes the size of the container. A quota is for one volume, so select that first."
            },
            {
              "icon": "snapshot",
              "label": "Snapshots",
              "reason": "Select a volume first."
            },
            {
              "icon": "check",
              "label": "Check",
              "reason": "Check looks at the whole drive. Select the drive first."
            },
            {
              "icon": "info",
              "id": "drive-info\u001f\\\\.\\PhysicalDrive2\u001f11111111-aaaa",
              "label": "Info",
              "tip": "Shows everything that is known about it"
            }
          ]
        }
      ],
      "drive": "\\\\.\\PhysicalDrive2",
      "ejectId": "eject-device\u001f\\\\.\\PhysicalDrive2",
      "facts": [
        [
          "Type",
          "USB External Physical Disk"
        ],
        [
          "Connection",
          "USB"
        ],
        [
          "Capacity",
          "931.0 GB"
        ],
        [
          "Partition Map",
          "GUID Partition Map"
        ],
        [
          "Used by APFS",
          "315.0 GB"
        ],
        [
          "Device",
          "Disk 2"
        ],
        [
          "Not used",
          "430.8 GB"
        ]
      ],
      "heading": "External",
      "holds": "1 CONTAINER WITH 3 VOLUMES",
      "icon": "external",
      "isGrey": false,
      "job": null,
      "key": "\\\\.\\PhysicalDrive2",
      "name": "Samsung Portable SSD T7",
      "note": null,
      "subtitle": "USB External Physical Disk · GUID Partition Map",
      "tools": [
        {
          "icon": "add",
          "label": "Add Volume",
          "reason": "Select a container first."
        },
        {
          "icon": "delete",
          "label": "Delete Volume",
          "reason": "Select a volume first."
        },
        {
          "icon": "erase",
          "id": "drive-erase\u001f\\\\.\\PhysicalDrive2",
          "label": "Erase",
          "tip": "Deletes everything on this drive and sets it up again. It asks first."
        },
        {
          "icon": "resize",
          "label": "Resize",
          "reason": "Select a container first."
        },
        {
          "icon": "rename",
          "label": "Rename",
          "reason": "Select a volume first."
        },
        {
          "icon": "limit",
          "label": "Quota Size",
          "reason": "Select a volume first."
        },
        {
          "icon": "snapshot",
          "label": "Snapshots",
          "reason": "Select a volume first."
        },
        {
          "icon": "check",
          "id": "drive-check\u001f\\\\.\\PhysicalDrive2",
          "label": "Check",
          "tip": "Looks for damage on this drive. It changes and repairs nothing."
        },
        {
          "icon": "info",
          "id": "drive-info\u001f\\\\.\\PhysicalDrive2\u001f",
          "label": "Info",
          "tip": "Shows everything that is known about it"
        }
      ]
    },
    {
      "actions": [
        {
          "id": "eject-device\u001f\\\\.\\PhysicalDrive3",
          "label": "Eject drive",
          "tooltip": "Finishes saving and disconnects every volume, so that you can unplug the drive"
        }
      ],
      "bar": [
        [
          "v0",
          "Container",
          "1.0 GB",
          0.007812501164153392
        ],
        [
          "unused",
          "Not used",
          "127.0 GB",
          0.9921874988358466
        ]
      ],
      "capacity": "128.0 GB",
      "cards": [
        {
          "ejectId": "eject\u001f\\\\.\\PhysicalDrive3\u001fTest",
          "key": "Test",
          "letter": "G",
          "letterId": null,
          "locks": false,
          "menu": [
            {
              "disabled": false,
              "id": "mount-ro\u001f\\\\.\\PhysicalDrive3\u001fTest",
              "label": "Mount again read-only",
              "tip": "Protects the files from being changed until you allow it again"
            },
            {
              "disabled": true,
              "id": "letter\u001f\\\\.\\PhysicalDrive3\u001fTest",
              "label": "Change drive letter…",
              "reason": "This volume has no letter of its own that could be saved.",
              "tip": "The letter this volume gets in File Explorer"
            }
          ],
          "openId": "open\u001f\\\\.\\PhysicalDrive3\u001fTest",
          "palette": "Green",
          "primary": null,
          "reconnecting": false,
          "space": null,
          "stateText": "Healthy read/write",
          "summary": "Full read/write access is available.",
          "title": "Test"
        }
      ],
      "children": [
        {
          "actions": [
            {
              "id": "eject-all\u001f\\\\.\\PhysicalDrive3\u001f2222",
              "label": "Eject container",
              "tooltip": "Finishes saving and disconnects every volume in this container"
            }
          ],
          "bar": [
            [
              "other",
              "APFS itself",
              "20.0 MB",
              0.01953125
            ],
            [
              "free",
              "Free",
              "1004.0 MB",
              0.98046875
            ]
          ],
          "capacity": "1.0 GB",
          "cards": [
            {
              "ejectId": "eject\u001f\\\\.\\PhysicalDrive3\u001fTest",
              "key": "Test",
              "letter": "G",
              "letterId": null,
              "locks": false,
              "menu": [
                {
                  "disabled": false,
                  "id": "mount-ro\u001f\\\\.\\PhysicalDrive3\u001fTest",
                  "label": "Mount again read-only",
                  "tip": "Protects the files from being changed until you allow it again"
                },
                {
                  "disabled": true,
                  "id": "letter\u001f\\\\.\\PhysicalDrive3\u001fTest",
                  "label": "Change drive letter…",
                  "reason": "This volume has no letter of its own that could be saved.",
                  "tip": "The letter this volume gets in File Explorer"
                }
              ],
              "openId": "open\u001f\\\\.\\PhysicalDrive3\u001fTest",
              "palette": "Green",
              "primary": null,
              "reconnecting": false,
              "space": null,
              "stateText": "Healthy read/write",
              "summary": "Full read/write access is available.",
              "title": "Test"
            }
          ],
          "children": [
            {
              "actions": [],
              "bar": [
                [
                  "other",
                  "APFS itself",
                  "20.0 MB",
                  0.01953125
                ],
                [
                  "free",
                  "Free",
                  "1004.0 MB",
                  0.98046875
                ]
              ],
              "capacity": "1.0 GB",
              "cards": [
                {
                  "ejectId": "eject\u001f\\\\.\\PhysicalDrive3\u001fTest",
                  "key": "Test",
                  "letter": "G",
                  "letterId": null,
                  "locks": false,
                  "menu": [
                    {
                      "disabled": false,
                      "id": "mount-ro\u001f\\\\.\\PhysicalDrive3\u001fTest",
                      "label": "Mount again read-only",
                      "tip": "Protects the files from being changed until you allow it again"
                    },
                    {
                      "disabled": true,
                      "id": "letter\u001f\\\\.\\PhysicalDrive3\u001fTest",
                      "label": "Change drive letter…",
                      "reason": "This volume has no letter of its own that could be saved.",
                      "tip": "The letter this volume gets in File Explorer"
                    }
                  ],
                  "openId": "open\u001f\\\\.\\PhysicalDrive3\u001fTest",
                  "palette": "Green",
                  "primary": null,
                  "reconnecting": false,
                  "space": null,
                  "stateText": "Healthy read/write",
                  "summary": "Full read/write access is available.",
                  "title": "Test"
                }
              ],
              "children": [],
              "drive": "\\\\.\\PhysicalDrive3",
              "ejectId": "eject\u001f\\\\.\\PhysicalDrive3\u001fTest",
              "facts": [
                [
                  "Mount Point",
                  "G:"
                ],
                [
                  "Type",
                  "APFS"
                ],
                [
                  "Capacity",
                  "1.0 GB"
                ],
                [
                  "Available",
                  "1004.0 MB"
                ],
                [
                  "Used",
                  "0 bytes"
                ],
                [
                  "Quota Size",
                  "None"
                ],
                [
                  "Connection",
                  "USB"
                ],
                [
                  "Device",
                  "Disk 3"
                ]
              ],
              "holds": "SHARED BY 1 VOLUME",
              "icon": "volume",
              "isGrey": false,
              "isMounted": true,
              "job": null,
              "key": "Test",
              "name": "Test",
              "note": null,
              "openId": "open\u001f\\\\.\\PhysicalDrive3\u001fTest",
              "subtitle": "APFS Volume · APFS",
              "tools": [
                {
                  "icon": "add",
                  "label": "Add Volume",
                  "reason": "Select a container first."
                },
                {
                  "icon": "delete",
                  "label": "Delete Volume",
                  "reason": "This is the only volume. Erase the drive instead."
                },
                {
                  "icon": "erase",
                  "label": "Erase",
                  "reason": "Only a whole drive can be erased. Select the drive first."
                },
                {
                  "icon": "resize",
                  "label": "Resize",
                  "reason": "Volumes share the space of their container. Select the container, or set a quota size."
                },
                {
                  "icon": "rename",
                  "id": "rename\u001f\\\\.\\PhysicalDrive3\u001fTest",
                  "label": "Rename",
                  "tip": "Gives this volume another name"
                },
                {
                  "icon": "limit",
                  "id": "limit\u001f\\\\.\\PhysicalDrive3\u001fTest",
                  "label": "Quota Size",
                  "tip": "Sets how much space this volume may use at most"
                },
                {
                  "icon": "snapshot",
                  "id": "snapshots\u001f\\\\.\\PhysicalDrive3\u001fTest",
                  "label": "Snapshots",
                  "tip": "Keeps all files as they are now, to look at them later"
                },
                {
                  "icon": "check",
                  "label": "Check",
                  "reason": "Check looks at the whole drive. Select the drive first."
                },
                {
                  "icon": "info",
                  "id": "drive-info\u001f\\\\.\\PhysicalDrive3\u001fTest",
                  "label": "Info",
                  "tip": "Shows everything that is known about it"
                }
              ]
            }
          ],
          "drive": "\\\\.\\PhysicalDrive3",
          "ejectId": "eject-all\u001f\\\\.\\PhysicalDrive3\u001f2222",
          "facts": [
            [
              "Type",
              "APFS Container"
            ],
            [
              "Capacity",
              "1.0 GB"
            ],
            [
              "Volumes",
              "1"
            ],
            [
              "Available",
              "1004.0 MB"
            ],
            [
              "Connection",
              "USB"
            ],
            [
              "Used",
              "20.0 MB"
            ],
            [
              "Device",
              "Disk 3"
            ],
            [
              "Can grow to",
              "128.0 GB"
            ]
          ],
          "holds": "SHARED BY 1 VOLUME",
          "icon": "container",
          "isGrey": false,
          "job": null,
          "key": "2222",
          "name": "Container",
          "note": null,
          "subtitle": "APFS Container on Samsung Flash Drive",
          "tools": [
            {
              "icon": "add",
              "id": "drive-add\u001f\\\\.\\PhysicalDrive3\u001f2222",
              "label": "Add Volume",
              "tip": "Makes another volume, which shares the space of this container"
            },
            {
              "icon": "delete",
              "label": "Delete Volume",
              "reason": "Select a volume first."
            },
            {
              "icon": "erase",
              "label": "Erase",
              "reason": "Only a whole drive can be erased. Select the drive first."
            },
            {
              "icon": "resize",
              "id": "drive-resize\u001f\\\\.\\PhysicalDrive3\u001f2222",
              "label": "Resize",
              "tip": "Makes this container larger or smaller. All files stay."
            },
            {
              "icon": "rename",
              "label": "Rename",
              "reason": "A container has no name. Select a volume to rename it."
            },
            {
              "icon": "limit",
              "label": "Quota Size",
              "reason": "Resize changes the size of the container. A quota is for one volume, so select that first."
            },
            {
              "icon": "snapshot",
              "label": "Snapshots",
              "reason": "Select a volume first."
            },
            {
              "icon": "check",
              "label": "Check",
              "reason": "Check looks at the whole drive. Select the drive first."
            },
            {
              "icon": "info",
              "id": "drive-info\u001f\\\\.\\PhysicalDrive3\u001f2222",
              "label": "Info",
              "tip": "Shows everything that is known about it"
            }
          ]
        }
      ],
      "drive": "\\\\.\\PhysicalDrive3",
      "ejectId": "eject-device\u001f\\\\.\\PhysicalDrive3",
      "facts": [
        [
          "Type",
          "USB External Physical Disk"
        ],
        [
          "Connection",
          "USB"
        ],
        [
          "Capacity",
          "128.0 GB"
        ],
        [
          "Partition Map",
          "GUID Partition Map"
        ],
        [
          "Used by APFS",
          "20.0 MB"
        ],
        [
          "Device",
          "Disk 3"
        ],
        [
          "Not used",
          "127.0 GB"
        ]
      ],
      "heading": "External",
      "holds": "1 CONTAINER WITH 1 VOLUME",
      "icon": "external",
      "isGrey": false,
      "job": null,
      "key": "\\\\.\\PhysicalDrive3",
      "name": "Samsung Flash Drive",
      "note": null,
      "subtitle": "USB External Physical Disk · GUID Partition Map",
      "tools": [
        {
          "icon": "add",
          "label": "Add Volume",
          "reason": "Select a container first."
        },
        {
          "icon": "delete",
          "label": "Delete Volume",
          "reason": "Select a volume first."
        },
        {
          "icon": "erase",
          "id": "drive-erase\u001f\\\\.\\PhysicalDrive3",
          "label": "Erase",
          "tip": "Deletes everything on this drive and sets it up again. It asks first."
        },
        {
          "icon": "resize",
          "label": "Resize",
          "reason": "Select a container first."
        },
        {
          "icon": "rename",
          "label": "Rename",
          "reason": "Select a volume first."
        },
        {
          "icon": "limit",
          "label": "Quota Size",
          "reason": "Select a volume first."
        },
        {
          "icon": "snapshot",
          "label": "Snapshots",
          "reason": "Select a volume first."
        },
        {
          "icon": "check",
          "id": "drive-check\u001f\\\\.\\PhysicalDrive3",
          "label": "Check",
          "tip": "Looks for damage on this drive. It changes and repairs nothing."
        },
        {
          "icon": "info",
          "id": "drive-info\u001f\\\\.\\PhysicalDrive3\u001f",
          "label": "Info",
          "tip": "Shows everything that is known about it"
        }
      ]
    },
    {
      "actions": [],
      "bar": [
        [
          "other",
          "EFI",
          "100.0 MB",
          0.00005241884121861225
        ],
        [
          "other",
          "Windows",
          "1.82 TB",
          0.9994637552543336
        ],
        [
          "unused",
          "Not used",
          "923.0 MB",
          0.0004838259044477911
        ]
      ],
      "capacity": "1.82 TB",
      "cards": [],
      "children": [],
      "drive": "\\\\.\\PhysicalDrive0",
      "ejectId": null,
      "facts": [
        [
          "Type",
          "NVMe Internal Physical Disk"
        ],
        [
          "Connection",
          "NVMe"
        ],
        [
          "Capacity",
          "1.82 TB"
        ],
        [
          "Partition Map",
          "GUID Partition Map"
        ],
        [
          "Used by APFS",
          "0 bytes"
        ],
        [
          "Device",
          "Disk 0"
        ],
        [
          "Not used",
          "923.0 MB"
        ]
      ],
      "heading": "Internal",
      "holds": "NO APFS",
      "icon": "internal",
      "isGrey": true,
      "job": null,
      "key": "\\\\.\\PhysicalDrive0",
      "name": "WD Black SN850",
      "note": "Windows runs from this disk, so it cannot be changed here.",
      "subtitle": "NVMe Internal Physical Disk · GUID Partition Map",
      "tools": [
        {
          "icon": "add",
          "label": "Add Volume",
          "reason": "There is no APFS on this drive."
        },
        {
          "icon": "delete",
          "label": "Delete Volume",
          "reason": "There is no APFS on this drive."
        },
        {
          "icon": "erase",
          "label": "Erase",
          "reason": "Windows runs from this disk, so it cannot be changed here."
        },
        {
          "icon": "resize",
          "label": "Resize",
          "reason": "There is no APFS on this drive."
        },
        {
          "icon": "rename",
          "label": "Rename",
          "reason": "There is no APFS on this drive."
        },
        {
          "icon": "limit",
          "label": "Quota Size",
          "reason": "There is no APFS on this drive."
        },
        {
          "icon": "snapshot",
          "label": "Snapshots",
          "reason": "There is no APFS on this drive."
        },
        {
          "icon": "check",
          "label": "Check",
          "reason": "There is no APFS on this drive."
        },
        {
          "icon": "info",
          "id": "drive-info\u001f\\\\.\\PhysicalDrive0\u001f",
          "label": "Info",
          "tip": "Shows everything that is known about it"
        }
      ]
    },
    {
      "actions": [
        {
          "id": "mount-all\u001fD:\\Images\\Backup.img",
          "label": "Mount all",
          "tooltip": "Mounts every volume here that is not mounted yet"
        }
      ],
      "bar": [
        [
          "v0",
          "Container",
          "16.0 MB",
          1.0
        ]
      ],
      "capacity": "16.0 MB",
      "cards": [
        {
          "ejectId": null,
          "key": "Backup",
          "letter": null,
          "letterId": null,
          "locks": false,
          "menu": [
            {
              "disabled": false,
              "id": "mount-ro\u001fD:\\Images\\Backup.img\u001fBackup",
              "label": "Mount read-only",
              "tip": "Files can be opened and copied, but not changed"
            },
            {
              "disabled": true,
              "id": "letter\u001fD:\\Images\\Backup.img\u001fBackup",
              "label": "Change drive letter…",
              "reason": "This volume has no letter of its own that could be saved.",
              "tip": "The letter this volume gets in File Explorer"
            }
          ],
          "openId": null,
          "palette": "Gray",
          "primary": {
            "accent": true,
            "id": "mount\u001fD:\\Images\\Backup.img\u001fBackup",
            "label": "Mount",
            "tooltip": "Makes the files available in File Explorer"
          },
          "reconnecting": false,
          "space": null,
          "stateText": "Not mounted",
          "summary": "The APFS volume is not mounted.",
          "title": "Backup"
        }
      ],
      "children": [
        {
          "actions": [
            {
              "id": "mount-all\u001fD:\\Images\\Backup.img\u001f3333",
              "label": "Mount all",
              "tooltip": "Mounts every volume here that is not mounted yet"
            }
          ],
          "bar": [
            [
              "v0",
              "Backup",
              "3.0 MB",
              0.1875
            ],
            [
              "other",
              "APFS itself",
              "1.0 MB",
              0.0625
            ],
            [
              "free",
              "Free",
              "12.0 MB",
              0.75
            ]
          ],
          "capacity": "16.0 MB",
          "cards": [
            {
              "ejectId": null,
              "key": "Backup",
              "letter": null,
              "letterId": null,
              "locks": false,
              "menu": [
                {
                  "disabled": false,
                  "id": "mount-ro\u001fD:\\Images\\Backup.img\u001fBackup",
                  "label": "Mount read-only",
                  "tip": "Files can be opened and copied, but not changed"
                },
                {
                  "disabled": true,
                  "id": "letter\u001fD:\\Images\\Backup.img\u001fBackup",
                  "label": "Change drive letter…",
                  "reason": "This volume has no letter of its own that could be saved.",
                  "tip": "The letter this volume gets in File Explorer"
                }
              ],
              "openId": null,
              "palette": "Gray",
              "primary": {
                "accent": true,
                "id": "mount\u001fD:\\Images\\Backup.img\u001fBackup",
                "label": "Mount",
                "tooltip": "Makes the files available in File Explorer"
              },
              "reconnecting": false,
              "space": null,
              "stateText": "Not mounted",
              "summary": "The APFS volume is not mounted.",
              "title": "Backup"
            }
          ],
          "children": [
            {
              "actions": [],
              "bar": [
                [
                  "v0",
                  "Backup",
                  "3.0 MB",
                  0.1875
                ],
                [
                  "other",
                  "APFS itself",
                  "1.0 MB",
                  0.0625
                ],
                [
                  "free",
                  "Free",
                  "12.0 MB",
                  0.75
                ]
              ],
              "capacity": "16.0 MB",
              "cards": [
                {
                  "ejectId": null,
                  "key": "Backup",
                  "letter": null,
                  "letterId": null,
                  "locks": false,
                  "menu": [
                    {
                      "disabled": false,
                      "id": "mount-ro\u001fD:\\Images\\Backup.img\u001fBackup",
                      "label": "Mount read-only",
                      "tip": "Files can be opened and copied, but not changed"
                    },
                    {
                      "disabled": true,
                      "id": "letter\u001fD:\\Images\\Backup.img\u001fBackup",
                      "label": "Change drive letter…",
                      "reason": "This volume has no letter of its own that could be saved.",
                      "tip": "The letter this volume gets in File Explorer"
                    }
                  ],
                  "openId": null,
                  "palette": "Gray",
                  "primary": {
                    "accent": true,
                    "id": "mount\u001fD:\\Images\\Backup.img\u001fBackup",
                    "label": "Mount",
                    "tooltip": "Makes the files available in File Explorer"
                  },
                  "reconnecting": false,
                  "space": null,
                  "stateText": "Not mounted",
                  "summary": "The APFS volume is not mounted.",
                  "title": "Backup"
                }
              ],
              "children": [],
              "drive": "D:\\Images\\Backup.img",
              "ejectId": null,
              "facts": [
                [
                  "Mount Point",
                  "Not mounted"
                ],
                [
                  "Type",
                  "APFS"
                ],
                [
                  "Capacity",
                  "16.0 MB"
                ],
                [
                  "Available",
                  "12.0 MB"
                ],
                [
                  "Used",
                  "3.0 MB"
                ],
                [
                  "Quota Size",
                  "None"
                ],
                [
                  "Connection",
                  "Image file"
                ],
                [
                  "Device",
                  "D:\\Images\\Backup.img"
                ]
              ],
              "holds": "SHARED BY 1 VOLUME",
              "icon": "volume",
              "isGrey": false,
              "isMounted": false,
              "job": null,
              "key": "Backup",
              "name": "Backup",
              "note": null,
              "openId": null,
              "subtitle": "APFS Volume · APFS",
              "tools": [
                {
                  "icon": "add",
                  "label": "Add Volume",
                  "reason": "Select a container first."
                },
                {
                  "icon": "delete",
                  "label": "Delete Volume",
                  "reason": "This is the only volume. Delete the image file instead."
                },
                {
                  "icon": "erase",
                  "label": "Erase",
                  "reason": "Only a whole drive can be erased. Select the drive first."
                },
                {
                  "icon": "resize",
                  "label": "Resize",
                  "reason": "Volumes share the space of their container. Select the container, or set a quota size."
                },
                {
                  "icon": "rename",
                  "id": "rename\u001fD:\\Images\\Backup.img\u001fBackup",
                  "label": "Rename",
                  "tip": "Gives this volume another name"
                },
                {
                  "icon": "limit",
                  "id": "limit\u001fD:\\Images\\Backup.img\u001fBackup",
                  "label": "Quota Size",
                  "tip": "Sets how much space this volume may use at most"
                },
                {
                  "icon": "snapshot",
                  "id": "snapshots\u001fD:\\Images\\Backup.img\u001fBackup",
                  "label": "Snapshots",
                  "tip": "Keeps all files as they are now, to look at them later"
                },
                {
                  "icon": "check",
                  "label": "Check",
                  "reason": "Check looks at the whole drive. Select the drive first."
                },
                {
                  "icon": "info",
                  "id": "drive-info\u001fD:\\Images\\Backup.img\u001fBackup",
                  "label": "Info",
                  "tip": "Shows everything that is known about it"
                }
              ]
            }
          ],
          "drive": "D:\\Images\\Backup.img",
          "ejectId": null,
          "facts": [
            [
              "Type",
              "APFS Container"
            ],
            [
              "Capacity",
              "16.0 MB"
            ],
            [
              "Volumes",
              "1"
            ],
            [
              "Available",
              "12.0 MB"
            ],
            [
              "Connection",
              "Image file"
            ],
            [
              "Used",
              "4.0 MB"
            ],
            [
              "Device",
              "D:\\Images\\Backup.img"
            ],
            [
              "Can grow to",
              "90.0 GB"
            ]
          ],
          "holds": "SHARED BY 1 VOLUME",
          "icon": "container",
          "isGrey": false,
          "job": null,
          "key": "3333",
          "name": "Container",
          "note": null,
          "subtitle": "APFS Container on Backup.img",
          "tools": [
            {
              "icon": "add",
              "id": "drive-add\u001fD:\\Images\\Backup.img\u001f3333",
              "label": "Add Volume",
              "tip": "Makes another volume, which shares the space of this container"
            },
            {
              "icon": "delete",
              "label": "Delete Volume",
              "reason": "Select a volume first."
            },
            {
              "icon": "erase",
              "label": "Erase",
              "reason": "Only a whole drive can be erased. Select the drive first."
            },
            {
              "icon": "resize",
              "id": "drive-resize\u001fD:\\Images\\Backup.img\u001f3333",
              "label": "Resize",
              "tip": "Makes this container larger or smaller. All files stay."
            },
            {
              "icon": "rename",
              "label": "Rename",
              "reason": "A container has no name. Select a volume to rename it."
            },
            {
              "icon": "limit",
              "label": "Quota Size",
              "reason": "Resize changes the size of the container. A quota is for one volume, so select that first."
            },
            {
              "icon": "snapshot",
              "label": "Snapshots",
              "reason": "Select a volume first."
            },
            {
              "icon": "check",
              "label": "Check",
              "reason": "Check looks at the whole drive. Select the drive first."
            },
            {
              "icon": "info",
              "id": "drive-info\u001fD:\\Images\\Backup.img\u001f3333",
              "label": "Info",
              "tip": "Shows everything that is known about it"
            }
          ]
        }
      ],
      "drive": "D:\\Images\\Backup.img",
      "ejectId": null,
      "facts": [
        [
          "Type",
          "Disk Image"
        ],
        [
          "Connection",
          "Image file"
        ],
        [
          "Capacity",
          "16.0 MB"
        ],
        [
          "Partition Map",
          "Not divided"
        ],
        [
          "Used by APFS",
          "4.0 MB"
        ],
        [
          "Device",
          "D:\\Images\\Backup.img"
        ],
        [
          "Not used",
          "0 bytes"
        ]
      ],
      "heading": "Disk images",
      "holds": "1 CONTAINER WITH 1 VOLUME",
      "icon": "image",
      "isGrey": false,
      "job": null,
      "key": "D:\\Images\\Backup.img",
      "name": "Backup.img",
      "note": null,
      "subtitle": "Disk Image",
      "tools": [
        {
          "icon": "add",
          "label": "Add Volume",
          "reason": "Select a container first."
        },
        {
          "icon": "delete",
          "label": "Delete Volume",
          "reason": "Select a volume first."
        },
        {
          "icon": "erase",
          "label": "Erase",
          "reason": "An image file cannot be erased. Delete the file instead."
        },
        {
          "icon": "resize",
          "label": "Resize",
          "reason": "Select a container first."
        },
        {
          "icon": "rename",
          "label": "Rename",
          "reason": "Select a volume first."
        },
        {
          "icon": "limit",
          "label": "Quota Size",
          "reason": "Select a volume first."
        },
        {
          "icon": "snapshot",
          "label": "Snapshots",
          "reason": "Select a volume first."
        },
        {
          "icon": "check",
          "id": "drive-check\u001fD:\\Images\\Backup.img",
          "label": "Check",
          "tip": "Looks for damage on this drive. It changes and repairs nothing."
        },
        {
          "icon": "info",
          "id": "drive-info\u001fD:\\Images\\Backup.img\u001f",
          "label": "Info",
          "tip": "Shows everything that is known about it"
        }
      ]
    }
  ],
  "footer": "APFS Access 2.0.1",
  "settings": [
    {
      "checked": false,
      "id": "start-with-windows",
      "label": "Start with Windows",
      "tip": "Your drives are ready as soon as you sign in"
    },
    {
      "checked": false,
      "disabled": true,
      "id": "start-minimized",
      "label": "Start minimized to the tray",
      "reason": "This only counts when APFS Access starts with Windows.",
      "tip": "When it starts together with Windows, only the icon beside the clock appears"
    },
    {
      "checked": true,
      "id": "show-tips",
      "label": "Show tips",
      "tip": "Short explanations like this one"
    },
    {
      "id": "theme",
      "items": [
        {
          "checked": true,
          "id": "theme-system",
          "label": "Follow Windows"
        },
        {
          "checked": false,
          "id": "theme-light",
          "label": "Light"
        },
        {
          "checked": false,
          "id": "theme-dark",
          "label": "Dark"
        }
      ],
      "label": "Theme"
    },
    {
      "id": "language",
      "items": [
        {
          "checked": true,
          "id": "language-system",
          "label": "Follow Windows"
        },
        {
          "checked": false,
          "id": "language-en",
          "label": "English"
        },
        {
          "checked": false,
          "id": "language-ar",
          "label": "العربية"
        },
        {
          "checked": false,
          "id": "language-zh",
          "label": "中文"
        },
        {
          "checked": false,
          "id": "language-fr",
          "label": "Français"
        },
        {
          "checked": false,
          "id": "language-ru",
          "label": "Русский"
        },
        {
          "checked": false,
          "id": "language-es",
          "label": "Español"
        }
      ],
      "label": "Language"
    },
    {
      "separator": true
    },
    {
      "disabled": false,
      "id": "report",
      "label": "Copy problem report…",
      "tip": "Shows the text first. It has no names or files in it, and nothing is sent."
    },
    {
      "disabled": false,
      "id": "open-github",
      "label": "Open GitHub page",
      "tip": "Opens your browser: news, help and problem reports"
    },
    {
      "disabled": false,
      "id": "star-github",
      "label": "Star APFS Access on GitHub",
      "tip": "Do you like the app? Opens your browser, where a click on Star helps others find it."
    },
    {
      "disabled": false,
      "id": "check-update",
      "label": "Check for updates",
      "tip": "Only looks for a newer version. You decide when it is installed."
    },
    {
      "separator": true
    },
    {
      "disabled": false,
      "id": "quit",
      "label": "Quit APFS Access",
      "tip": "Ejects all APFS volumes safely first"
    }
  ]
};
