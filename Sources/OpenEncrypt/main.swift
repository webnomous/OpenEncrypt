import AppKit

// Lock the process down before any UI or framework code runs.
let lockdown = Lockdown.engage()

let application = NSApplication.shared
let delegate = AppDelegate(lockdown: lockdown)
application.delegate = delegate
application.setActivationPolicy(.regular)
application.run()
