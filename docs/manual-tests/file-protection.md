# File protection

Every file the app creates has the iOS data-protection class of its purpose (`docs/02-architecture.md` §6 has the
table). The class decides whether the file can be read while the device is locked. The tests check what is asked for:
the Mac they run on reports one class for every file, whatever was asked (§6). This case checks what the files on a
device have.

iOS gives an app's files `NSFileProtectionCompleteUntilFirstUserAuthentication` unless told otherwise, and a new file
takes its directory's class, so finding that class on the vault's files (steps 3 and 4) does not show that the app set
it. Steps 9 to 13 do: they put another class on the files and check that the app sets its own again.

It is the case `mise-tasks/test/contract-runs.txt` names for `AppleFileAttributePolicy`'s `classReadsBack`, and shows
that for each of the policy's purposes that has a class. A staged file's class (steps 6 and 8) is the one it was
*created* with, since nothing sets it afterwards, and neither the CSV's nor the PDF's is the one iOS gives by itself.
For a directory or record of the vault or of the device's own, no step shows the class it was created with, as against
the one set on it a moment later. `SyncStores` is not there, since the app does not sync yet.

### Each file Watchword creates carries its purpose's protection class (iPhone and iPad)

Use an iPhone or iPad with a passcode, and a Debug build started from Xcode so that the debugger is attached. Delete the
app from the device first: a directory an older build made keeps the class it had then, but for the vault's own and the
device-local store's.

Steps:
1. Run the app, create a vault, add an item with a password, open the security report and wait for its first check.
   Leave the vault unlocked.
2. Pause the app (Debug > Pause), and give the debugger's console these two commands. The second lists every file and
   directory in the App Group container, each with its class, whether it is kept out of backups, and when it was last
   written:

   ```
   expression -l Swift -- import Foundation
   expression -l Swift -- for case let url as URL in FileManager.default.enumerator(at: FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: Bundle.main.object(forInfoDictionaryKey: "WatchwordAppGroup") as! String)!, includingPropertiesForKeys: nil)! { print(url.path, (try? FileManager.default.attributesOfItem(atPath: url.path))?[.protectionKey] ?? "no class", (try? url.resourceValues(forKeys: [.isExcludedFromBackupKey]))?.isExcludedFromBackup ?? false, (try? FileManager.default.attributesOfItem(atPath: url.path))?[.modificationDate] ?? "no date") }
   ```

3. **Expected**: `Library/Application Support/Watchword`, and in it `Watchword.sqlite`, `Watchword.sqlite-wal` and
   `Watchword.sqlite-shm`, have `NSFileProtectionCompleteUntilFirstUserAuthentication` and are in backups (`false`).
4. **Expected**: `DeviceLocal` in the same directory, and every `.wwl` file in it, have
   `NSFileProtectionCompleteUntilFirstUserAuthentication` and are kept out of backups (`true`). There is at least one
   such file, and none whose name begins with `.tmp-`.
5. Continue the app, export the vault as CSV, choose "Save File…" and leave the system's sheet open. Pause, and run the
   second command again with the container's URL replaced by `FileManager.default.temporaryDirectory`.
6. **Expected**: `Watchword Staging` and the one folder in it are kept out of backups (`true`), and the CSV in that
   folder has `NSFileProtectionCompleteUnlessOpen`.
7. Continue, cancel the sheet, and save the Emergency Kit as a PDF, again leaving the sheet open. Pause, and list the
   temporary directory once more.
8. **Expected**: the PDF below `Watchword Staging` has `NSFileProtectionComplete`, its folder is kept out of backups
   (`true`), and the CSV and its folder are gone.
9. Continue, cancel the sheet, and pause. Give the vault's directory, the database's three files and `DeviceLocal`
   another class, then repeat the listing of step 2. **From here to the end, keep the device awake and unlocked**: this
   class makes a file unreadable while it is locked.

   ```
   expression -l Swift -- for name in ["", "/Watchword.sqlite", "/Watchword.sqlite-wal", "/Watchword.sqlite-shm", "/DeviceLocal"] { try! FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: Bundle.main.object(forInfoDictionaryKey: "WatchwordAppGroup") as! String)!.path + "/Library/Application Support/Watchword" + name) }
   ```

10. **Expected**: all five have `NSFileProtectionComplete` (or the rest of the case would show nothing). Note the time.
11. Do not continue. Stop the app, which kills it, so its `-wal` and `-shm` stay as they are, and start it again from
    Xcode. Unlock, change the item's password, open the security report and wait for its check. Pause, and repeat the
    listing of step 2.
12. **Expected**: the vault's directory, `Watchword.sqlite`, `Watchword.sqlite-wal` and `Watchword.sqlite-shm` have
    `NSFileProtectionCompleteUntilFirstUserAuthentication` again, and are in backups (`false`). The app set it on each
    when it opened the database.
13. **Expected**: `DeviceLocal` has `NSFileProtectionCompleteUntilFirstUserAuthentication` again, set before each record
    is written, and is kept out of backups (`true`). So is every `.wwl` file in it, with that class, and at least one was
    written after the time noted in step 10 (the last column, in UTC).

An app whose policy did nothing passes steps 3 and 4 but for the backup flags, and fails 6 and 8. It fails 12 and 13
too: the five keep `NSFileProtectionComplete`, and the new record gets it from its directory.
