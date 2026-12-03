//
//  SRPLogViewController.m
//  SRP-VPN-Connect
//

#import "SRPLogViewController.h"
#import "../Core/SRPCore/SSLog.h"
#import <errno.h>

@implementation SRPLogViewController {
    UITextView *_textView;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Connection Log";
    self.view.backgroundColor = UIColor.systemBackgroundColor;

    self.navigationItem.rightBarButtonItems = @[
        [[UIBarButtonItem alloc] initWithImage:[UIImage systemImageNamed:@"arrow.clockwise"]
                                         style:UIBarButtonItemStylePlain
                                        target:self action:@selector(onRefresh)],
        [[UIBarButtonItem alloc] initWithImage:[UIImage systemImageNamed:@"square.and.arrow.up"]
                                         style:UIBarButtonItemStylePlain
                                        target:self action:@selector(onShare:)],
        [[UIBarButtonItem alloc] initWithImage:[UIImage systemImageNamed:@"trash"]
                                         style:UIBarButtonItemStylePlain
                                        target:self action:@selector(onClear)],
    ];

    _textView = [UITextView new];
    _textView.editable = NO;
    _textView.selectable = YES;
    _textView.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    _textView.textColor = UIColor.labelColor;
    _textView.backgroundColor = UIColor.systemBackgroundColor;
    _textView.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:_textView];
    [NSLayoutConstraint activateConstraints:@[
        [_textView.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [_textView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [_textView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [_textView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
    ]];
    [self onRefresh];
}

- (void)onRefresh {
    NSError *error = nil;
    NSString *log = SRPReadConnectionLog(SRPConnectionLogURL(), &error);
    if (error && !([error.domain isEqualToString:NSPOSIXErrorDomain] && error.code == ENOENT)) {
        _textView.text = [NSString stringWithFormat:@"Could not read the connection log. %@", error.localizedDescription];
    } else {
        _textView.text = log.length ? log : @"The connection log is empty.";
    }
    // auto-scroll to the end
    dispatch_async(dispatch_get_main_queue(), ^{
        NSRange end = NSMakeRange(self->_textView.text.length, 0);
        [self->_textView scrollRangeToVisible:end];
    });
}

- (void)onClear {
    NSError *error = nil;
    if (SRPClearConnectionLog(SRPConnectionLogURL(), &error)) {
        [self onRefresh];
    } else {
        _textView.text = [NSString stringWithFormat:@"Could not clear the connection log. %@", error.localizedDescription];
    }
}

- (void)onShare:(UIBarButtonItem *)sender {
    NSURL *url = SRPConnectionLogURL();
    if (![NSFileManager.defaultManager isReadableFileAtPath:url.path]) {
        [self onRefresh];
        return;
    }
    UIActivityViewController *share = [[UIActivityViewController alloc]
        initWithActivityItems:@[url] applicationActivities:nil];
    share.popoverPresentationController.barButtonItem = sender;
    [self presentViewController:share animated:YES completion:nil];
}

@end
