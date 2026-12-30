# Typing into an item

Requirements F1.2 and F5.7, and `docs/02-architecture.md` §15 (the item editor). What a system keyboard, a secure field
and a menu do with what is typed is the system's, and SwiftUI has no setting for some of it.

### The keyboard changes nothing of a secret

`ItemEditorTests` types two hyphens and both kinds of quote into a shown password and into recovery codes, on a
simulator and a Mac as they come. What it does not cover is a real keyboard, and what the settings do.

Steps:
1. On an iPhone, with Smart Punctuation, Auto-Correction and Auto-Capitalisation on in Settings, edit an item. With the
   on-screen keyboard type `"it's -- teh"` into a user name, a shown PIN and a security answer, and `xn--e1afmkfd.com`
   into the websites. Save, and open the item again.
2. **Expected**: each is as typed: straight quotes, two hyphens, no capital, `teh` left alone.
3. Paste `пароль-é` into a shown password. **Expected**: it is taken as it is.
4. With a second keyboard installed whose letters are not Latin (Russian, Greek), tap a user name, a security answer
   and a shown password, switch to it and type a word. **Expected**: note whether the keyboard can be switched there. If
   it can, the word is stored as typed; if not, that is a fault to report: such a word could then only be pasted.
5. On a Mac, with "Use smart quotes and dashes" on in Keyboard settings, type the same into a shown password and the box
   for recovery codes. **Expected**: as typed.
6. Type it into the notes and a tag. **Expected**: `teh` is left alone and there is no capital; the quotes and the
   hyphens may be changed.

### A secure field gone back to

Steps:
1. On an iPhone, edit an item, tap its password (hidden), then tap the notes, then the password again, and type a letter.
2. **Expected**: note whether the old password was cleared by the first letter (a system behaviour of secure fields).
   Cancel, open the item again: the password is the old one.
3. Press Show first, then do the same. **Expected**: the letter is added where the caret is.

### A shown secret and the system's Copy

Steps:
1. Edit an item, press Show beside its password, select the text and use the system's own Copy. Paste it on another of
   your devices, and again here after two minutes.
2. **Expected**: note whether both give the password (the residual in §15). Press Copy beside the field instead and do
   the same: neither does.
3. On iOS 18 or macOS 15 and later, with Apple Intelligence on, select the text of the notes and of a shown password.
4. **Expected**: Writing Tools are not offered.

### Closing without saving

Steps:
1. On an iPhone, edit an item, change nothing and swipe the editor down. **Expected**: it closes.
2. Again, and type a letter in the notes. Swipe down. **Expected**: it stays. Press Cancel: it asks, and Keep Editing
   leaves the letter there.
3. On a Mac, type a letter in the notes and press Escape. **Expected**: it asks.

### Recovery codes on a Mac in Dark Mode

Steps:
1. On a Mac in Dark Mode, edit an item, add Recovery codes and type two.
2. **Expected**: the text and the caret can be read against the box, in light mode too when the system is switched.

### Return, and the question about a website

Steps:
1. On a Mac, type a tag into New tag and press Return. **Expected**: the tag is added, and the editor stays open.
2. Add `cityl1brary.org` to the websites of an item for `citylibrary.org`, press Save, and Add Anyway.
3. **Expected**: the editor closes, and the item's screen shows both websites.
4. Add a One-time code, type `hunter2` as its key, scroll to the notes and press Save.
5. **Expected**: a line under the form names the row, wherever the form is scrolled to, and goes once the row is right.

### The largest text

Steps:
1. With the largest accessibility text size on an iPhone, edit an item with a password, then open its screen.
2. **Expected**: the value has the row's whole width, with Generate, Show and Copy below it, one under another.

### Several lines

Steps:
1. Add Recovery codes, and paste a list of ten codes copied from a site's page.
2. **Expected**: one code on each line. Save: the item's screen counts ten not used.
3. Copy text of two lines, and paste it into a new password field, hidden.
4. **Expected**: note whether the field keeps the line break. Where it does, the field is replaced by one that asks for
   Show before it can be seen or edited.

### A one-time code beside another app's

Steps:
1. Copy a site's setup key, open Watchword, unlock it, add a One-time code to an item, paste and save. Give the same key
   to another authenticator.
2. **Expected**: both show the same code, and change it at the same moment.
3. Start editing an item on an iPhone, then leave for the browser and come back.
4. **Expected**: Watchword is locked, and after unlocking the editor is closed and nothing of it was saved. The row had
   said so.

### The Add Field and More menus

Steps:
1. With VoiceOver on, open Add Field, choose PIN, type one, open the row's More menu, move it up, and remove it.
2. **Expected**: every menu item is read by name, the removal asks first and names the field, and the row's fields are
   read with the name shown above them. More, Generate, Show, Copy and a recovery code's Mark Used each say what of.
   Rename, and Add Field, leave VoiceOver and the keyboard in the box to type in, once the menu has closed.
3. On a Mac, add a Security question. **Expected**: the two boxes say in themselves which is the question and which the
   answer, and the question has the focus. Add Recovery codes: the box of several lines has it.
4. With VoiceOver on, press Save with a one-time code whose key is `hunter2`. **Expected**: the line under the form is
   read out, and again when Save is pressed again.

### Going on where the item changed elsewhere

Steps:
1. On two devices, open the same item. On one, change its password, a tag and the notes, save and sync. On the other,
   already editing, change the title, the password and the notes. Let it sync, and press Save.
2. **Expected**: the editor scrolls to its top and says that the item was changed somewhere else; VoiceOver reads the
   line under the form. The title typed is in the form, the other device's tag too, and the password and the notes are
   listed with what each device has.
3. With VoiceOver on, go through an entry. **Expected**: every button says what of ("Use Mine, Password"), and no
   hidden value is read out, only that it is hidden. After Use Mine it says that your change is in the form.
4. Before Save on a second try, press Show on a password row of the form. Change the item on the other device again,
   sync, and press Save. **Expected**: no password is shown in the form that opens.
5. Press Use Mine for the password and Add Mine Below for the notes, and Save. **Expected**: both devices have your
   password after a sync, and the notes have the other device's lines and then yours.
6. On an iPhone with the largest text, do step 1 again, with notes of 60 lines on both. **Expected**: both values and
   every button can be read, and More shows the notes whole.
7. Do step 1 again on an iPhone and add a website that resembles a saved one (`cityl1brary.org` beside
   `citylibrary.org`) before the second Save. **Expected**: Save Without Them is followed by the question about the
   website, and Add Anyway saves.

### An item's earlier versions

Steps:
1. Change an item's password, then its user name, and take out a security question. On the item's screen, open History.
2. **Expected**: three versions, newest first, each with a date and the names of what changed, never a value. With
   VoiceOver on, a hidden value in a version is read only as hidden, and every Put Back says what of.
3. Open the oldest version, show the old password, and lock the app from another window or with the system's lock.
   Unlock, and open it again. **Expected**: it is hidden.
4. Show it and Copy it. **Expected**: it is gone from the clipboard after the usual time, and is not offered on another
   device.
5. Put the password back. **Expected**: only the password changes; the line under it says that it is the same now, and
   VoiceOver stays by it; the item has four earlier versions.
6. Do it with the largest text on an iPhone, in dark appearance, and in the smallest window on a Mac. **Expected**: every
   line and button can be read and reached.
