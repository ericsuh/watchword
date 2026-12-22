# ADR 0002: Native user interface only

Status: accepted, 2026-10-13.

## Bottom line

**SwiftUI for every screen, with separate native apps for macOS and iOS. No web views and no Mac Catalyst.**

## Problems and solutions

| Problem | Solution |
| --- | --- |
| Web-view shells such as Electron and Tauri are ruled out (PRD P2). | SwiftUI, with AppKit or UIKit where SwiftUI lacks an API (menu bar extra, `NSSharingService`, secure text fields). |
| Mac Catalyst would let one codebase serve iPad and Mac, but it cannot provide AutoFill on the Mac: Apple's documentation says `ASCredentialProviderViewController` "ignores calls from Mac apps built with Mac Catalyst". | A native macOS app target of its own. |
| Web content in the interface would add attack surface. | None at all: help pages are native too, with no `WKWebView`. |

## Costs

There are two app targets and two AutoFill extension targets. They share one Swift package, and views stay thin so that
only presentation is written twice.
