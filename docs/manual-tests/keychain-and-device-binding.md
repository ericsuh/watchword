# The Keychain, and what stays on this device

`docs/02-architecture.md` §5 and §11. The Secret Key and the quick-unlock key are stored for this device only
(`ThisDeviceOnly`), so a backup or a transfer to another device must not carry them. `mise run app:test-keychain
--team <ID>` checks the Keychain round trip itself on a Mac; these cases check what a person can see.

### The account survives quitting and reopening the app

Steps:
1. Create an account, add an item, and quit Watchword from the app switcher.
2. Open Watchword.
3. **Expected**: "Watchword is locked". The account password unlocks, and the item is there. The Secret Key is not
   asked for.

### A wrong account password never unlocks

Steps:
1. On the lock screen, type a wrong password and choose "Unlock".
2. **Expected**: an error, and the app stays locked. The message does not say whether the password or anything
   else was the cause.

### A device restored from a backup asks for the Secret Key, once

`docs/02-architecture.md` §10. Have the Emergency Kit at hand. On the first device, turn on biometric unlock, and turn
Watchword on for AutoFill.

Steps:
1. Back the device up (to a Mac, encrypted, or to iCloud).
2. Erase a second device, or this one, and restore the backup onto it. Give it a passcode.
3. Turn Watchword on for AutoFill on the restored device, and ask it for a password in Safari.
4. **Expected**: it says that this device does not have your Secret Key and to open Watchword. Nothing is filled.
5. Open Watchword.
6. **Expected**: "Watchword is locked". Face ID or Touch ID is not offered.
7. Type the account password and choose "Unlock".
8. **Expected**: it stays locked, says why this device has no Secret Key, and asks for it. The password is still there.
9. Type the key with its last character left out, and choose "Unlock".
10. **Expected**: it says that this is not a complete Secret Key.
11. Choose "Show". **Expected**: the key is readable under its field, which still shows dots. With a keyboard of another
    company installed and chosen, the system's own keyboard is up while the cursor is in the field, shown or not.
12. Go to another app and come back at once. **Expected**: the key is hidden again, and still typed.
13. Lock the device's screen for a minute and unlock it. **Expected**: the password and the key are gone. If they are
    not, note it: iOS suspended the app before telling it. Then lock the screen for longer than the idle timeout (5
    minutes on iOS). **Expected**: they are gone.
14. Type the password, and the key as the kit prints it, and choose "Unlock".
15. **Expected**: the vault opens, with every item that was in the backup.
16. **Expected**: iOS offered no Passwords key over the Secret Key field, and does not offer to save anything. If it
    does either, record it in `docs/06-adversarial-review.md` Z97.
17. Lock, and unlock with the password.
18. **Expected**: the Secret Key is not asked for again.
19. In Settings, turn biometric unlock on, lock, and unlock with it. Ask AutoFill for a password again.
20. **Expected**: both work.

### Turning the passcode off asks for the Secret Key again

Turning the passcode off deletes the Keychain items that need one, says
[Apple](https://developer.apple.com/documentation/security/ksecattraccessiblewhenpasscodesetthisdeviceonly).

Steps:
1. Turn the device's passcode off, open Watchword and enter the account password.
2. **Expected**: it asks for the Secret Key.
3. Type the key from the kit, and choose "Unlock".
4. **Expected**: it stays locked and says that this device could not save the key and needs a passcode. If it opens,
   note it: the Keychain stored the key without a passcode.
5. Turn a passcode on, and enter the password and the key again.
6. **Expected**: the vault opens, with everything that was in it.

### Deleting the app removes the account from the device

Steps:
1. Delete Watchword from the device and install it again.
2. **Expected**: the first screen is "Create your Watchword account". Nothing from the earlier account is shown or
   offered.

### The device passcode is required for the Keychain items

Steps:
1. On a device with no passcode, install Watchword and try to create an account.
2. **Expected**: account creation either explains that a device passcode is needed, or completes without offering
   quick unlock. It never stores the account without the protection `docs/02-architecture.md` §11 states. Note
   which of the two you saw.
