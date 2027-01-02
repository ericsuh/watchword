# Quick unlock (Face ID and Touch ID)

Requirements F5.2 to F5.5 and `docs/02-architecture.md` §5. On a real device the Local Unlock Key is held by the
Keychain behind the Secure Enclave; none of that exists in the simulator.

It is the case `mise-tasks/test/contract-runs.txt` names for three obligations of `SystemKeychainStore`:
`releasesTheUnlockKeyToThePersonAlone` ("Face ID or Touch ID unlocks the app", the face or finger not recognised, and
the prompt cancelled), `keepsTheUnlockKeyOfEachAccount` ("Changing the account password keeps Face ID or Touch ID on,
with the new key" and "Turning quick unlock off takes effect at once"; that another account's key stays is not shown,
since the app holds one account) and `bindsTheUnlockKeyToTheEnrolment` ("A finger added and removed again"). It is also
the case for `LocalAuthenticationGate`'s `followsTheEnrolment` ("Enrolling a new face or finger requires the password
again"). In that one the app compares the enrolment before it asks the Keychain, so it does not show what the Keychain
would have said; the finger added and removed again does.

### Turning quick unlock on asks for the account password

Steps:
1. Unlock Watchword with the account password and open Settings.
2. Under "Quick unlock", turn on "Unlock with biometrics".
3. **Expected**: an alert titled "Enter your account password" appears. Nothing is turned on yet.
4. Type a wrong password and choose "Turn On".
5. **Expected**: an error is shown and the switch is off.
6. Turn the switch on again, type the right password and choose "Turn On".
7. **Expected**: the switch stays on.

### Face ID or Touch ID unlocks the app

Steps:
1. With quick unlock on, leave Watchword for the Home Screen and come back.
2. **Expected**: the screen says "Watchword is locked" and offers "Use biometrics".
3. Choose "Use biometrics" and let the device recognise you.
4. **Expected**: the system's Face ID or Touch ID prompt appears, and then the item list.

### The prompt does not end the unlock, and leaving the app does

The app takes the prompt for no event at all, which rests on the system making it inactive and not sending it to the
background (`docs/02-architecture.md` §10, "Lock wins").

Steps:
1. Lock Watchword. Choose "Use biometrics", let the prompt wait for half a minute, then let the device recognise you.
   On an iPhone also do it once with the first try failing. On a Mac also do it once with a paired Apple Watch, if you
   have one.
2. **Expected**: the vault opens each time and stays open. If the screen says "Watchword locked. Unlock it and try
   again.", the system counted the prompt as leaving the app: record it in `docs/06-adversarial-review.md` Z280.
3. Lock. Choose "Use biometrics" and, with the prompt up, lock the device's screen. Unlock the device and open
   Watchword.
4. **Expected**: Watchword is locked.
5. On an iPhone, type the account password, choose "Unlock" and go to the Home Screen at once. Come back.
6. **Expected**: Watchword is locked, or was open before you left and has locked since. The item list never appears
   without another unlock.

### A face or finger that is not recognised does not unlock, and three failures require the password

Steps:
1. Lock Watchword. Choose "Use biometrics" and make the recognition fail (cover the camera, or use a finger that is
   not enrolled) until the system gives up.
2. **Expected**: Watchword stays locked.
3. Repeat until that has happened three times.
4. **Expected**: "Use biometrics" is no longer offered, or choosing it says the password is required. Only the
   account password unlocks.
5. Unlock with the account password.
6. **Expected**: after the next lock, "Use biometrics" is offered again.

### Cancelling the system prompt does not unlock

Steps:
1. Lock Watchword, choose "Use biometrics", and cancel the system prompt.
2. **Expected**: Watchword stays locked, with no error that suggests anything was wrong.

### Enrolling a new face or finger requires the password again

Steps:
1. With quick unlock on, lock Watchword.
2. In the system Settings, add a fingerprint, or set up an alternative appearance for Face ID.
3. Open Watchword and choose "Use biometrics".
4. **Expected**: Watchword does not unlock with biometrics. It asks for the account password.
5. Unlock with the account password, lock, and choose "Use biometrics".
6. **Expected**: biometrics work again.

### A finger added and removed again

The system's record of the enrolment is then, as far as is known, what it was, so the app refuses nothing and what
answers is the Keychain. Apple does not say what it answers, nor whether the enrolment put back revives the key: the
tests assume that it does not (`docs/02-architecture.md` §10). **Record which of the three below happened, with the OS
version.**

Steps:
1. With quick unlock on, lock Watchword. Use a device with Touch ID. Do not open Watchword until step 3.
2. In the system Settings, add a fingerprint, and remove that one again.
3. Open Watchword and choose "Use biometrics", with the finger that was enrolled all along.
4. **Expected**: one of these.
   - "Biometric settings changed. Enter your password, then turn quick unlock on again.": the key is gone, or the
     system's record did not come back to what it was.
   - "Not recognised. Try again or enter your password.", without the finger having been tried or although it is the
     right one: the key is there and refused. Choose "Use biometrics" twice more. **Expected**: after that only the
     account password is offered.
   - The vault opens: the key was revived. Record it in ADR 0012's guide, D4, where the opposite is assumed.
5. Unlock with the account password.
6. **Expected**: the vault opens. After the first answer "Unlock with biometrics" is off in Settings; after the second
   it is on, and biometrics work at the next lock.

### On a Mac, a Watch after a new finger

A known limit of F5.3 (`docs/02-architecture.md` §10): on a Mac a paired Apple Watch can release the key too, and
nothing ties it to the enrolment. The app compares the enrolment before it asks; the AutoFill extension cannot. Needs a
Mac with Touch ID and an Apple Watch set up to approve, and Watchword turned on for AutoFill.

Steps:
1. With quick unlock on, lock Watchword. In System Settings add a fingerprint. Do not open Watchword.
2. In Safari, ask Watchword to fill a password, and approve on the Watch, not with a finger.
3. Record the macOS version and whether it fills. It may: that is the limit. If it refuses, record that, and the
   message.
4. Ask again and use the new finger. **Expected**: it does not unlock.
5. Open Watchword and choose "Use biometrics". **Expected**: it asks for the account password without asking the Watch
   or a finger.
6. Ask Safari for a password again, and approve on the Watch if you are asked. **Expected**: only the account password
   opens the extension now.

### On a Mac without Touch ID, or with macOS 14, biometric unlock is off or holds

What names the enrolment there is the paired Watch alone, or one value of the system's that Apple does not promise
(`docs/02-architecture.md` §10). Needs a Mac with an Apple Watch set up to approve, and no finger enrolled; or any Mac
with macOS 14.

Steps:
1. Unlock with the account password and turn on "Unlock with biometrics" in Settings.
2. **Expected**: it is on; or "Biometric unlock is not available on this device." and it stays off. Record which, with
   the macOS version and whether a finger or a Watch is enrolled. Where it is off, stop here.
3. Lock Watchword and unlock it with the account password. **Expected**: it is still on in Settings.
4. Take the Watch out of reach (or turn on its flight mode), wait a minute, and do step 3 again. Record whether it is
   still on: the system may count only the Watches it can reach.
5. Enrol a finger (a first one, or another) and do step 3 again. **Expected**: it is off in Settings.

### Changing the account password keeps Face ID or Touch ID on, with the new key

Steps:
1. With quick unlock on, open Settings and choose "Change Account Password". Type the current password and a new one
   twice, and choose "Change".
2. **Expected**: the sheet says "Your account password is changed" and "Biometric unlock is still on." No biometric
   prompt appears.
3. Choose "Done", lock Watchword and choose "Use biometrics".
4. **Expected**: the vault opens.
5. Lock again and type the old password, then the new one.
6. **Expected**: the old one is refused and the new one opens the vault.
7. Change the password once more and lock the device's screen the moment you have chosen "Change". Unlock the device
   and open Watchword.
8. **Expected**: the unlock screen says which password to use, at once or within a few seconds, and that one opens it.

### A password changed on a device removed since is asked about

This needs a second device that syncs with the first, which no production build does yet.

Steps:
1. On the second device, change the account password and sync.
2. On the first, sync, then unlock it with its own password if it asks. Remove the second device in Settings, Devices,
   turning "Change the account password too" off.
3. On the first, open "Change Account Password", fill it in and choose "Change".
4. **Expected**: the sheet asks "Did you change your password on another device?", and the text is readable whole. The
   buttons are "Cancel" and "Change Anyway".
5. Choose "Cancel", lock Watchword and unlock it with the password from the second device.
6. **Expected**: the vault opens, and "Change Account Password" now makes a change without asking.

### Removing the passcode removes quick unlock

Steps:
1. With quick unlock on, lock Watchword and turn the device passcode off in the system Settings.
2. Open Watchword.
3. **Expected**: only the account password is offered. After unlocking with it, the "Unlock with biometrics" switch
   in Settings is off or cannot be turned on.
4. Turn the passcode back on when you are done.

### Turning quick unlock off takes effect at once

Steps:
1. In Settings, turn "Unlock with biometrics" off. Leave the app and come back.
2. **Expected**: only the account password is offered.

### Restarting the device does not skip the password rules

Steps:
1. With quick unlock on, restart the device and unlock it with its passcode.
2. Open Watchword and choose "Use biometrics".
3. **Expected**: either the biometric prompt appears and unlocks, or the account password is asked for. The item
   list never appears without one of the two.
