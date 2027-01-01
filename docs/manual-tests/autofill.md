# Password AutoFill

Requirements F6.1, F6.6, F6.9 and F11.3 to F11.7; `docs/02-architecture.md` §9.3 and §10. The system runs the
extension in a process of its own, for a provider a person turned on, and shares the vault and the Keychain with it only
in a signed build. **Until the first case here has passed on a device, nothing shows that Watchword fills a password.**

Some cases record what the system does rather than check what Watchword does: Apple's documentation does not say, or it
says something no test here has seen. Write the answer down in the case, with the system's version.

Before you start: a signed build on the device (see [README](README.md)), an account with quick unlock on, and these
items, each with a user name and a password: one for a site you can sign in to in Safari and in its own app; two for
one other site; one with "Hide from AutoFill suggestions" on; and one in the archive. Do every case on an iPhone and,
where it applies, on a Mac.

## Filling

### A password is filled in Safari

Steps:
1. In Settings, turn Watchword on under AutoFill & Passwords (on a Mac: System Settings, General, AutoFill & Passwords).
2. In Safari open the site's sign-in page over `https`, tap the password field, then the key on the keyboard, and choose
   Watchword (on a Mac, from the field's menu).
3. **Expected**: Watchword asks to be unlocked. No login is shown before that.
4. Unlock with the account password.
5. **Expected**: the page's address is at the top, and the list holds that site's login and no other.
6. Choose it.
7. **Expected**: the user name and password are in the page's fields, and Watchword is gone.
8. Do steps 2 and 3 again at once.
9. **Expected**: Watchword is locked again: no login is shown before another unlock.

### A password is filled in an app

Steps:
1. Do the case above in the site's own app, on an iPhone and on a Mac.
2. **Expected**: the same. If Watchword says "This app or page did not say what it is", the system named no site:
   record the app.

### What the system names

Apple says that the more specific identifiers come first. What Safari and apps really send is not documented, and what
Watchword may offer rests on it (`docs/02-architecture.md` §9.2, "The names of a request").

Steps:
1. On a development build with a debugger attached, set a breakpoint in the extension's `prepareCredentialList(for:)`
   and ask to fill: on a page at a site's bare domain, on one at a subdomain, in a frame of another site (a page that
   embeds a sign-in), and in two apps with several associated domains.
2. Record for each only the number of identifiers and the kind of each in order (URL, domain, app, other), and whether
   each host is equal to, below or above the one before. For the apps, record too whether every domain the app
   claims is there, or only those whose site vouches for the app in turn (its `apple-app-site-association` file):
   whether an app can name a site that is not its own. **Never record the addresses of sites you have accounts at.**
3. **Expected**: with a URL, it is the page's own address. Without one, no domain comes before its own subdomain unless
   the app names both on purpose. If a page is ever named by a broader domain alone, or a frame by the outer page,
   record it as a finding, and so an app with more than 64 names: it is refused.

### A site with two logins, one with none, and logins kept out

Steps:
1. Open the site with two logins, and unlock.
2. **Expected**: both are listed and neither is chosen for you.
3. Open a site none of your items is for.
4. **Expected**: "Nothing to fill", with the page's address and one button, Close.
5. Open the sites of the hidden item and of the archived one.
6. **Expected**: neither item is listed.

### A look-alike and a page over http are refused, with no way on

Steps:
1. Save an item for an address one letter away from a site you can open, then open that site and ask Watchword.
2. **Expected**: both addresses and the reason. The one button is Go Back, and the saved address cannot be tapped.
3. Open a page over `http` whose site is saved, and ask Watchword.
4. **Expected**: it says the page was not loaded over a secure connection. The one button is Close. If the system did
   not say that the page was `http`, a list appears instead: record it (`docs/02-architecture.md` §9).

### A suggestion

This version gives the system no suggestions to show. If one of Watchword's appears above the keyboard, record where it
came from. The cases for them come with the publishing of identities, and with them what a suggestion hands back and on
which hosts the system offers it (`docs/02-architecture.md` §9.1).

## Two processes

### Unlocking in the extension leaves the app's quick unlock on

Steps:
1. Unlock the app with the account password, then leave it.
2. Fill a password, unlocking with Face ID or Touch ID.
3. **Expected**: the system's prompt appears by itself, once, over Watchword's screen.
4. Open the app and choose "Use biometrics".
5. **Expected**: it unlocks. Settings still shows quick unlock on.

Record whether the prompt appears and works with only the app's own `NSFaceIDUsageDescription`: the extension carries
one too, and whether it needs it is not verified.

### Failures in the extension count in the app

Steps:
1. Ask to fill, and make the recognition fail until the system gives up. Do it three times.
2. **Expected**: Watchword then offers only the account password, in the extension and in the app.

### A new finger or face is refused by the extension

The app compares the system's record of enrolled biometrics with the one at enrolment. The extension cannot: Apple says
that record differs between processes. It relies on the Keychain alone, which should no longer release the key. **That
is the design and has not been tested on any device; this case is the test.**

Steps:
1. With quick unlock on, lock the app. In the system's Settings add a finger, or an alternative appearance. Do not open
   Watchword.
2. Ask to fill a password.
3. **Expected**: the new finger or face does not unlock Watchword, and neither does the old one. The account password
   does.
4. Open the app.
5. **Expected**: "Use biometrics" is refused there too until the account password has been entered.

On a Mac a paired Apple Watch is a second way to the key, which a new finger does not close:
[`quick-unlock.md`](quick-unlock.md), "On a Mac, a Watch after a new finger".

### A password changed on another device

Needs sync, which no production build has yet. Then: change the account password elsewhere, and ask to fill here before
opening the app. **Expected**: neither password is accepted, and the message says to open Watchword.

### After an update

Steps:
1. Install a newer build over this one and do not open it. Ask to fill.
2. **Expected**: the account password is asked for, not Face ID or Touch ID. If the newer build changed the database,
   "Open Watchword first" says that it was updated.
3. Open the app, unlock it with the password, and ask again.
4. **Expected**: the fill works.

### Before there is an account

Steps:
1. Delete and install the app, turn the provider on without opening Watchword, and ask to fill.
2. **Expected**: "Open Watchword first". Opening the app afterwards starts with onboarding, as on a new device.

## Leaving

### Every way out locks and answers

Steps, each from a new request with the list showing, then once more with the system's prompt showing:
1. Tap Cancel (on a Mac press Escape too).
2. Swipe the sheet down.
3. Go to the Home Screen; on a Mac, switch to another app.
4. Lock the device; on a Mac, lock the screen, then put it to sleep.
5. **Expected**, each time: the page is usable again, nothing was filled, and the next request asks for an unlock.

On iOS, record whether locking the device alone ends the request before the view goes away: Apple does not say whether
an extension is sent `protectedDataWillBecomeUnavailableNotification`. If it is not, the view going away and the host
in the background are what ends it. With two windows side by side on an iPad, one app asking and the other sent to the
background: the request must stay.

Record which of these the system reports to the extension (leaving the app is documented for iOS only), and whether the
system's prompt stays up after Watchword's screen has gone.

### A list left alone is taken away

Steps:
1. Leave the list on screen without touching it for longer than the idle timeout (five minutes on an iPhone, ten on a
   Mac), with the device kept awake.
2. **Expected**: the logins are gone and Watchword asks to be unlocked again.

### The provider turned off and on, and one request after another

Steps:
1. Turn Watchword off as a provider. **Expected**: it is no longer offered.
2. Turn it on. **Expected**: the first case passes again.
3. Fill on ten pages one after another, then on two Safari tabs, asking on the second before finishing on the first.
4. **Expected**: every fill is for the page it was asked on. No page receives another's login, and none hangs.

### The system's own offer to save

Steps:
1. Unlock the extension by typing the account password, several times, on an iPhone signed in to iCloud Keychain.
2. **Expected**: iOS does not offer to save the account password. If it does, record it in
   `docs/06-adversarial-review.md` Z97.

### A large vault

Steps:
1. Import 5,000 items. Attach Instruments, or the memory gauge of a Debug build, to the extension, and fill.
2. Record the extension's highest memory, whether the system ended it, and the time from the unlock to the list, for the
   oldest iPhone at hand.
