// SPDX-License-Identifier: GPL-3.0-or-later
#import <Cocoa/Cocoa.h>
#import <MetalKit/MetalKit.h>

#include <cmath>

#include "gpu/display.h"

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

namespace sable {

bool display_available() { return MTLCreateSystemDefaultDevice() != nil; }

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

    MTKView* view = [[MTKView alloc] initWithFrame:frame device:device];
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

    [window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
    [NSApp run];
    [window orderOut:nil];
    return renderer.frames;
  }
}

}  // namespace sable
