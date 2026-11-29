// SPDX-License-Identifier: GPL-3.0-or-later
#import <Cocoa/Cocoa.h>
#import <MetalKit/MetalKit.h>

#include <cmath>

#include "gpu/display.h"

@class SableLauncher;
static __weak SableLauncher* g_launcher = nil;

// ---------------------------------------------------------------- launcher UI

@interface SableLauncher : NSObject
@property(nonatomic) sable::LauncherHooks* hooks;
@property(nonatomic, weak) NSWindow* window;
@property(nonatomic, strong) NSTextField* status;
@property(nonatomic, strong) NSButton* openButton;
@property(nonatomic, strong) NSButton* demoButton;
@property(nonatomic, strong) NSButton* libsButton;
@property(nonatomic, strong) NSTextField* libsLabel;
@property(nonatomic) BOOL busy;
- (void)installInView:(NSView*)view;
- (void)openPath:(NSString*)path;
- (void)setStatus:(NSString*)text buttons:(BOOL)show;
- (void)refreshLibsLabel;
@end

@implementation SableLauncher

- (void)installInView:(NSView*)view {
  NSTextField* title = [NSTextField labelWithString:@"Sable"];
  title.font = [NSFont systemFontOfSize:34 weight:NSFontWeightBold];
  title.textColor = NSColor.whiteColor;

  self.status = [NSTextField wrappingLabelWithString:
                                 @"Choose a decrypted game folder or its .exe, or drag it onto this window."];
  self.status.font = [NSFont systemFontOfSize:14];
  self.status.textColor = [NSColor colorWithWhite:0.85 alpha:1];
  self.status.alignment = NSTextAlignmentCenter;
  self.status.preferredMaxLayoutWidth = 560;
  self.status.selectable = YES;

  self.openButton = [NSButton buttonWithTitle:@"Open Game…" target:self action:@selector(openGame:)];
  self.openButton.bezelStyle = NSBezelStyleRounded;
  self.openButton.keyEquivalent = @"\r";
  self.openButton.controlSize = NSControlSizeLarge;
  self.demoButton = [NSButton buttonWithTitle:@"Run Demo" target:self action:@selector(runDemo:)];
  self.demoButton.bezelStyle = NSBezelStyleRounded;
  self.demoButton.controlSize = NSControlSizeLarge;

  self.libsButton = [NSButton buttonWithTitle:@"System Libraries…" target:self action:@selector(chooseSystemLibs:)];
  self.libsButton.bezelStyle = NSBezelStyleRounded;
  self.libsButton.controlSize = NSControlSizeLarge;

  NSStackView* buttons = [NSStackView stackViewWithViews:@[ self.openButton, self.libsButton, self.demoButton ]];
  buttons.spacing = 12;

  self.libsLabel = [NSTextField wrappingLabelWithString:@""];
  self.libsLabel.font = [NSFont systemFontOfSize:12];
  self.libsLabel.textColor = [NSColor colorWithWhite:0.65 alpha:1];
  self.libsLabel.alignment = NSTextAlignmentCenter;
  self.libsLabel.preferredMaxLayoutWidth = 560;
  self.libsLabel.selectable = YES;
  [self refreshLibsLabel];

  NSStackView* stack = [NSStackView stackViewWithViews:@[ title, self.status, buttons, self.libsLabel ]];
  stack.orientation = NSUserInterfaceLayoutOrientationVertical;
  stack.alignment = NSLayoutAttributeCenterX;
  stack.spacing = 18;
  stack.translatesAutoresizingMaskIntoConstraints = NO;
  [view addSubview:stack];
  [NSLayoutConstraint activateConstraints:@[
    [stack.centerXAnchor constraintEqualToAnchor:view.centerXAnchor],
    [stack.centerYAnchor constraintEqualToAnchor:view.centerYAnchor],
    [stack.widthAnchor constraintLessThanOrEqualToConstant:600],
  ]];
}

- (void)openGame:(id)sender {
  if (self.busy) return;
  NSOpenPanel* panel = [NSOpenPanel openPanel];
  panel.title = @"Choose a game";
  panel.message = @"Select a decrypted game folder, or the game's .exe";
  panel.prompt = @"Open";
  panel.canChooseFiles = YES;
  panel.canChooseDirectories = YES;
  panel.allowsMultipleSelection = NO;
  panel.treatsFilePackagesAsDirectories = YES;
  [panel beginSheetModalForWindow:self.window
                completionHandler:^(NSModalResponse r) {
                  if (r == NSModalResponseOK && panel.URL) [self openPath:panel.URL.path];
                }];
}

- (void)refreshLibsLabel {
  if (self.hooks && self.hooks->system_libs_status)
    self.libsLabel.stringValue = [NSString stringWithUTF8String:self.hooks->system_libs_status().c_str()];
}

- (void)chooseSystemLibs:(id)sender {
  if (self.busy || !self.hooks || !self.hooks->set_system_libs) return;
  NSOpenPanel* panel = [NSOpenPanel openPanel];
  panel.title = @"Choose system libraries folder";
  panel.message = @"Select the folder of system DLLs dumped from your own console. Sable remembers it for every game.";
  panel.prompt = @"Use Folder";
  panel.canChooseFiles = NO;
  panel.canChooseDirectories = YES;
  panel.allowsMultipleSelection = NO;
  [panel beginSheetModalForWindow:self.window
                completionHandler:^(NSModalResponse r) {
                  if (r != NSModalResponseOK || !panel.URL) return;
                  std::string err = self.hooks->set_system_libs(panel.URL.path.fileSystemRepresentation);
                  if (!err.empty()) {
                    NSAlert* alert = [NSAlert new];
                    alert.alertStyle = NSAlertStyleWarning;
                    alert.messageText = @"Can't use this folder";
                    alert.informativeText = [NSString stringWithUTF8String:err.c_str()];
                    [alert beginSheetModalForWindow:self.window completionHandler:nil];
                  }
                  [self refreshLibsLabel];
                }];
}

- (void)runDemo:(id)sender {
  if (self.busy || !self.hooks || !self.hooks->run_demo) return;
  self.hooks->run_demo();
}

- (void)openPath:(NSString*)path {
  if (self.busy || !self.hooks || !self.hooks->open_path) return;
  if ([path isEqualToString:@"demo"]) {
    [self runDemo:nil];
    return;
  }
  std::string err = self.hooks->open_path(path.fileSystemRepresentation);
  if (!err.empty()) {
    NSAlert* alert = [NSAlert new];
    alert.alertStyle = NSAlertStyleWarning;
    alert.messageText = @"Can't open this game";
    alert.informativeText = [NSString stringWithUTF8String:err.c_str()];
    [alert beginSheetModalForWindow:self.window completionHandler:nil];
  }
}

- (void)setStatus:(NSString*)text buttons:(BOOL)show {
  self.status.stringValue = text;
  self.busy = !show;
  self.openButton.enabled = show;
  self.demoButton.enabled = show;
  self.libsButton.enabled = show;
  self.openButton.title = show ? @"Open Game…" : @"Running…";
}
@end

// ---------------------------------------------------------------- Metal view

@interface SableView : MTKView
@end

@implementation SableView
- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
  return (g_launcher && !g_launcher.busy) ? NSDragOperationCopy : NSDragOperationNone;
}
- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender {
  NSArray<NSURL*>* urls = [sender.draggingPasteboard readObjectsForClasses:@[ NSURL.class ]
                                                                   options:@{NSPasteboardURLReadingFileURLsOnlyKey : @YES}];
  if (!g_launcher || urls.count == 0) return NO;
  [g_launcher openPath:urls.firstObject.path];
  return YES;
}
@end

@interface SableRenderer : NSObject <MTKViewDelegate, NSWindowDelegate>
@property(nonatomic, strong) id<MTLCommandQueue> queue;
@property(nonatomic, weak) NSWindow* window;
@property(nonatomic) int frames;
@property(nonatomic) int maxFrames;
@property(nonatomic) BOOL titleUpdated;
@property(nonatomic) const std::atomic<bool>* guestDone;
@end

@implementation SableRenderer
- (void)mtkView:(MTKView*)view drawableSizeWillChange:(CGSize)size {
}

- (void)drawInMTKView:(MTKView*)view {
  if (self.maxFrames > 0 && self.frames >= self.maxFrames) {
    [NSApp stop:nil];
    // Post a dummy event so -[NSApp run] notices the stop immediately.
    [NSApp postEvent:[NSEvent otherEventWithType:NSEventTypeApplicationDefined
                                        location:NSZeroPoint
                                   modifierFlags:0
                                       timestamp:0
                                    windowNumber:0
                                         context:nil
                                         subtype:0
                                           data1:0
                                           data2:0]
             atStart:YES];
    return;
  }
  if (self.guestDone && self.guestDone->load() && !self.titleUpdated) {
    self.window.title = [self.window.title stringByAppendingString:@" (guest stopped)"];
    self.titleUpdated = YES;
  }
  double t = self.frames / 60.0;
  view.clearColor = MTLClearColorMake(0.04, 0.10 + 0.05 * std::sin(t), 0.07, 1.0);
  MTLRenderPassDescriptor* rp = view.currentRenderPassDescriptor;
  id<CAMetalDrawable> drawable = view.currentDrawable;
  if (!rp || !drawable) return;
  id<MTLCommandBuffer> cb = [self.queue commandBuffer];
  id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:rp];
  [enc endEncoding];
  [cb presentDrawable:drawable];
  [cb commit];
  self.frames++;
}

- (void)windowWillClose:(NSNotification*)note {
  [NSApp stop:nil];
}
@end

// ---------------------------------------------------------------- menu

static void install_menu(SableLauncher* launcher) {
  NSMenu* bar = [NSMenu new];

  NSMenuItem* appItem = [NSMenuItem new];
  NSMenu* appMenu = [NSMenu new];
  [appMenu addItemWithTitle:@"Quit Sable" action:@selector(terminate:) keyEquivalent:@"q"];
  appItem.submenu = appMenu;
  [bar addItem:appItem];

  if (launcher) {
    NSMenuItem* fileItem = [NSMenuItem new];
    NSMenu* fileMenu = [[NSMenu alloc] initWithTitle:@"File"];
    NSMenuItem* open = [fileMenu addItemWithTitle:@"Open Game…" action:@selector(openGame:) keyEquivalent:@"o"];
    open.target = launcher;
    NSMenuItem* demo = [fileMenu addItemWithTitle:@"Run Demo" action:@selector(runDemo:) keyEquivalent:@"d"];
    demo.target = launcher;
    NSMenuItem* libs = [fileMenu addItemWithTitle:@"Set System Libraries Folder…"
                                           action:@selector(chooseSystemLibs:)
                                    keyEquivalent:@"l"];
    libs.target = launcher;
    [fileMenu addItem:[NSMenuItem separatorItem]];
    [fileMenu addItemWithTitle:@"Close Window" action:@selector(performClose:) keyEquivalent:@"w"];
    fileItem.submenu = fileMenu;
    [bar addItem:fileItem];
  }
  NSApp.mainMenu = bar;
}

// ---------------------------------------------------------------- C++ API

namespace sable {

bool display_available() { return MTLCreateSystemDefaultDevice() != nil; }

void display_post_status(const std::string& text, bool show_buttons) {
  NSString* s = [NSString stringWithUTF8String:text.c_str()];
  dispatch_async(dispatch_get_main_queue(), ^{
    [g_launcher setStatus:s buttons:show_buttons];
  });
}

int run_display(const DisplayOptions& opts) {
  @autoreleasepool {
    id<MTLDevice> device = MTLCreateSystemDefaultDevice();
    if (!device) return 0;
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];

    NSRect frame = NSMakeRect(0, 0, opts.width, opts.height);
    NSWindow* window = [[NSWindow alloc]
        initWithContentRect:frame
                  styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                            NSWindowStyleMaskResizable | NSWindowStyleMaskMiniaturizable
                    backing:NSBackingStoreBuffered
                      defer:NO];
    window.title = [NSString stringWithUTF8String:opts.title.c_str()];
    window.releasedWhenClosed = NO;
    [window center];

    SableView* view = [[SableView alloc] initWithFrame:frame device:device];
    view.colorPixelFormat = MTLPixelFormatBGRA8Unorm;
    view.preferredFramesPerSecond = 60;

    SableRenderer* renderer = [SableRenderer new];
    renderer.queue = [device newCommandQueue];
    renderer.window = window;
    renderer.maxFrames = opts.max_frames;
    renderer.guestDone = opts.guest_done;
    view.delegate = renderer;
    window.delegate = renderer;
    window.contentView = view;

    SableLauncher* launcher = nil;
    if (opts.launcher) {
      launcher = [SableLauncher new];
      launcher.hooks = opts.launcher;
      launcher.window = window;
      [launcher installInView:view];
      [view registerForDraggedTypes:@[ NSPasteboardTypeFileURL ]];
      g_launcher = launcher;
    }
    install_menu(launcher);

    [window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];

    if (launcher && !opts.auto_open.empty()) {
      NSString* p = [NSString stringWithUTF8String:opts.auto_open.c_str()];
      dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [launcher openPath:p];
      });
    }

    [NSApp run];
    [window orderOut:nil];
    g_launcher = nil;
    return renderer.frames;
  }
}

}  // namespace sable
