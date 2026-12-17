// language: Objective-C++, file: ApiBridgeHook.mm, target: iOS arm64 (injected dylib)
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <CommonCrypto/CommonHMAC.h>
#include <math.h>
#include <stdint.h>

#ifndef SIGNING_SECRET_VALUE
#define SIGNING_SECRET_VALUE "REPLACE_WITH_YOUR_SIGNING_SECRET"
#endif

#define _KG_STR_IMPL(x) #x
#define _KG_STR(x) _KG_STR_IMPL(x)

static NSString *const kWorkerBaseURL = @"https://key-gate.mbinhle.workers.dev";
static NSString *const kSigningSecret = @"" _KG_STR(SIGNING_SECRET_VALUE);

static NSString *const kPrefUser = @"ApiBridge_SavedUser";
static NSString *const kPrefPass = @"ApiBridge_SavedPass";

static NSString *g_activeUser = nil;
static NSString *g_fullName   = @"";
static NSString *g_accNumber  = @"";
static double    g_balance    = 0;
static BOOL      g_unlocked   = NO;

static NSArray<NSString *> *kAccountPathKeywords(void) {
    return @[ @"balance", @"account", @"wallet", @"summary", @"profile", @"deposit", @"payment" ];
}

typedef NSURLSessionDataTask *(*orig_dataTask_t)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *));
static orig_dataTask_t orig_dataTaskWithRequest = NULL;

static NSString *hmac_sha256_hex(NSString *secret, NSString *message) {
    NSData *keyData = [secret dataUsingEncoding:NSUTF8StringEncoding];
    NSData *msgData = [message dataUsingEncoding:NSUTF8StringEncoding];
    if (!keyData || !msgData) return @"";
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CCHmac(kCCHmacAlgSHA256, keyData.bytes, keyData.length, msgData.bytes, msgData.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static UIViewController *top_vc(void) {
    UIWindow *keyWin = nil;
    for (UIScene *s in [UIApplication sharedApplication].connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:[UIWindowScene class]]) {
            for (UIWindow *w in ((UIWindowScene *)s).windows) {
                if (w.isKeyWindow) { keyWin = w; break; }
            }
        }
        if (keyWin) break;
    }
    UIViewController *vc = keyWin.rootViewController;
    while (vc.presentedViewController) vc = vc.presentedViewController;
    return vc;
}

static void post_signed_worker(NSString *path,
                               NSDictionary *payload,
                               void (^completion)(BOOL ok, NSDictionary *json, NSString *errMsg)) {
    NSURL *url = [NSURL URLWithString:[kWorkerBaseURL stringByAppendingString:path]];
    if (!url) {
        if (completion) completion(NO, nil, @"URL không hợp lệ");
        return;
    }

    NSData *bodyData = [NSJSONSerialization dataWithJSONObject:(payload ?: @{}) options:0 error:nil];
    NSString *rawBody = bodyData ? [[NSString alloc] initWithData:bodyData encoding:NSUTF8StringEncoding] : @"{}";
    if (!rawBody) rawBody = @"{}";

    uint64_t nowMs = (uint64_t)llround([[NSDate date] timeIntervalSince1970] * 1000.0);
    NSString *ts = [NSString stringWithFormat:@"%llu", nowMs];
    NSString *nonce = [[[NSUUID UUID] UUIDString] stringByReplacingOccurrencesOfString:@"-" withString:@""];
    NSString *sig = hmac_sha256_hex(kSigningSecret, [NSString stringWithFormat:@"%@.%@.%@", ts, nonce, rawBody]);

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 8.0;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [req setValue:ts forHTTPHeaderField:@"X-Timestamp"];
    [req setValue:nonce forHTTPHeaderField:@"X-Nonce"];
    [req setValue:sig forHTTPHeaderField:@"X-Signature"];
    req.HTTPBody = bodyData;

    [[[NSURLSession sharedSession] dataTaskWithRequest:req
                                     completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        (void)resp;
        if (err || !data) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (completion) completion(NO, nil, @"Không kết nối được Worker");
            });
            return;
        }
        id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        NSDictionary *dict = [parsed isKindOfClass:[NSDictionary class]] ? (NSDictionary *)parsed : nil;
        BOOL ok = dict && [dict[@"ok"] boolValue];
        NSString *reason = dict[@"reason"] ? [NSString stringWithFormat:@"%@", dict[@"reason"]] : @"Xác thực thất bại";
        dispatch_async(dispatch_get_main_queue(), ^{
            if (completion) completion(ok, dict, reason);
        });
    }] resume];
}

static id patch_balance_fields(id node, double newBalance, NSString *accNo, NSString *fullName) {
    if ([node isKindOfClass:[NSMutableDictionary class]]) {
        NSMutableDictionary *dict = (NSMutableDictionary *)node;
        NSArray *balanceKeys = @[
            @"balance", @"availableBalance", @"currentBalance",
            @"ledgerBalance", @"amount", @"totalBalance"
        ];
        for (NSString *k in balanceKeys) {
            if (dict[k] != nil && [dict[k] isKindOfClass:[NSNumber class]]) {
                dict[k] = @(newBalance);
            }
        }
        if (accNo.length > 0 && dict[@"accountNumber"] != nil) {
            dict[@"accountNumber"] = accNo;
        }
        if (fullName.length > 0 && dict[@"accountHolderName"] != nil) {
            dict[@"accountHolderName"] = fullName;
        }
        for (NSString *k in [dict allKeys]) {
            dict[k] = patch_balance_fields(dict[k], newBalance, accNo, fullName);
        }
        return dict;
    } else if ([node isKindOfClass:[NSMutableArray class]]) {
        NSMutableArray *arr = (NSMutableArray *)node;
        for (NSUInteger i = 0; i < arr.count; i++) {
            arr[i] = patch_balance_fields(arr[i], newBalance, accNo, fullName);
        }
        return arr;
    }
    return node;
}

static BOOL url_matches_account_api(NSString *urlStr) {
    NSString *lower = urlStr.lowercaseString ?: @"";
    for (NSString *kw in kAccountPathKeywords()) {
        if ([lower containsString:kw]) return YES;
    }
    return NO;
}

@interface BridgeGateVC : UIViewController
@property (nonatomic, strong) UITextField *userField;
@property (nonatomic, strong) UITextField *passField;
@property (nonatomic, strong) UILabel *errLabel;
@property (nonatomic, strong) UIButton *submitBtn;
@end

@implementation BridgeGateVC
- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.06 green:0.09 blue:0.16 alpha:0.97];

    UIView *card = [[UIView alloc] init];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.12 green:0.16 blue:0.23 alpha:1.0];
    card.layer.cornerRadius = 18.0;
    card.layer.borderWidth = 1.0;
    card.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.12].CGColor;
    [self.view addSubview:card];

    UILabel *title = [[UILabel alloc] init];
    title.translatesAutoresizingMaskIntoConstraints = NO;
    title.text = @"Xác Thực Tài Khoản";
    title.textColor = [UIColor whiteColor];
    title.font = [UIFont boldSystemFontOfSize:20.0];
    title.textAlignment = NSTextAlignmentCenter;
    [card addSubview:title];

    self.userField = [self makeField:@"Tên đăng nhập" secure:NO];
    self.userField.text = [[NSUserDefaults standardUserDefaults] stringForKey:kPrefUser] ?: @"";
    [card addSubview:self.userField];

    self.passField = [self makeField:@"Mật khẩu" secure:YES];
    self.passField.text = [[NSUserDefaults standardUserDefaults] stringForKey:kPrefPass] ?: @"";
    [card addSubview:self.passField];

    self.errLabel = [[UILabel alloc] init];
    self.errLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.errLabel.textColor = [UIColor colorWithRed:0.97 green:0.44 blue:0.44 alpha:1.0];
    self.errLabel.font = [UIFont systemFontOfSize:13.0];
    self.errLabel.textAlignment = NSTextAlignmentCenter;
    self.errLabel.numberOfLines = 0;
    [card addSubview:self.errLabel];

    self.submitBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    self.submitBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [self.submitBtn setTitle:@"Tiếp Tục" forState:UIControlStateNormal];
    [self.submitBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    self.submitBtn.titleLabel.font = [UIFont boldSystemFontOfSize:16.0];
    self.submitBtn.backgroundColor = [UIColor colorWithRed:0.15 green:0.39 blue:0.92 alpha:1.0];
    self.submitBtn.layer.cornerRadius = 10.0;
    [self.submitBtn addTarget:self action:@selector(onSubmit) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:self.submitBtn];

    [NSLayoutConstraint activateConstraints:@[
        [card.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
        [card.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24],
        [card.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24],
        [title.topAnchor constraintEqualToAnchor:card.topAnchor constant:22],
        [title.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [title.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [self.userField.topAnchor constraintEqualToAnchor:title.bottomAnchor constant:18],
        [self.userField.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [self.userField.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [self.userField.heightAnchor constraintEqualToConstant:44],
        [self.passField.topAnchor constraintEqualToAnchor:self.userField.bottomAnchor constant:12],
        [self.passField.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [self.passField.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [self.passField.heightAnchor constraintEqualToConstant:44],
        [self.errLabel.topAnchor constraintEqualToAnchor:self.passField.bottomAnchor constant:10],
        [self.errLabel.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [self.errLabel.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [self.submitBtn.topAnchor constraintEqualToAnchor:self.errLabel.bottomAnchor constant:12],
        [self.submitBtn.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [self.submitBtn.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [self.submitBtn.heightAnchor constraintEqualToConstant:46],
        [self.submitBtn.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-20]
    ]];
}

- (UITextField *)makeField:(NSString *)placeholder secure:(BOOL)secure {
    UITextField *tf = [[UITextField alloc] init];
    tf.translatesAutoresizingMaskIntoConstraints = NO;
    tf.backgroundColor = [UIColor colorWithRed:0.06 green:0.09 blue:0.16 alpha:1.0];
    tf.textColor = [UIColor whiteColor];
    tf.attributedPlaceholder = [[NSAttributedString alloc] initWithString:placeholder attributes:@{NSForegroundColorAttributeName: [UIColor colorWithWhite:0.6 alpha:1.0]}];
    tf.layer.cornerRadius = 10.0;
    tf.layer.borderWidth = 1.0;
    tf.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.15].CGColor;
    tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.secureTextEntry = secure;
    tf.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 12, 44)];
    tf.leftViewMode = UITextFieldViewModeAlways;
    return tf;
}

- (void)onSubmit {
    NSString *u = [self.userField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *p = [self.passField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (u.length == 0 || p.length == 0) {
        self.errLabel.text = @"Vui lòng nhập tên đăng nhập và mật khẩu";
        return;
    }
    self.submitBtn.enabled = NO;
    self.errLabel.textColor = [UIColor colorWithWhite:0.8 alpha:1.0];
    self.errLabel.text = @"Đang kiểm tra...";

    NSString *deviceId = [[[UIDevice currentDevice] identifierForVendor] UUIDString] ?: @"";
    post_signed_worker(@"/auth-login", @{ @"username": u, @"password": p, @"device_id": deviceId },
                       ^(BOOL ok, NSDictionary *json, NSString *errMsg) {
        self.submitBtn.enabled = YES;
        if (ok && json) {
            g_activeUser = json[@"username"] ?: u;
            g_fullName   = json[@"full_name"] ?: @"";
            g_accNumber  = json[@"account_number"] ?: @"";
            g_balance    = [json[@"balance"] doubleValue];
            g_unlocked   = YES;
            [[NSUserDefaults standardUserDefaults] setObject:u forKey:kPrefUser];
            [[NSUserDefaults standardUserDefaults] setObject:p forKey:kPrefPass];
            [[NSUserDefaults standardUserDefaults] synchronize];
            [self dismissViewControllerAnimated:YES completion:nil];
        } else {
            g_unlocked = NO;
            self.errLabel.textColor = [UIColor colorWithRed:0.97 green:0.44 blue:0.44 alpha:1.0];
            self.errLabel.text = errMsg;
        }
    });
}
@end

static void present_bridge_gate(NSString *initErr) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIViewController *root = top_vc();
        if (!root) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ present_bridge_gate(initErr); });
            return;
        }
        if ([root isKindOfClass:[BridgeGateVC class]]) return;
        BridgeGateVC *vc = [[BridgeGateVC alloc] init];
        vc.modalPresentationStyle = UIModalPresentationOverFullScreen;
        vc.modalInPresentation = YES;
        [root presentViewController:vc animated:YES completion:^{
            if (initErr.length > 0) vc.errLabel.text = initErr;
        }];
    });
}

static NSURLSessionDataTask *hooked_dataTaskWithRequest(
    id self,
    SEL _cmd,
    NSURLRequest *request,
    void (^completionHandler)(NSData *data, NSURLResponse *response, NSError *error)
) {
    NSString *urlStr = request.URL.absoluteString ?: @"";
    if ([urlStr containsString:@"key-gate.mbinhle.workers.dev"]) {
        return orig_dataTaskWithRequest(self, _cmd, request, completionHandler);
    }

    NSLog(@"[ApiBridge] %@ %@", request.HTTPMethod ?: @"GET", urlStr);

    if (!completionHandler) {
        return orig_dataTaskWithRequest(self, _cmd, request, completionHandler);
    }

    return orig_dataTaskWithRequest(self, _cmd, request, ^(NSData *data, NSURLResponse *response, NSError *error) {
        if (error || !data || !g_unlocked || g_activeUser.length == 0 || !url_matches_account_api(urlStr)) {
            completionHandler(data, response, error);
            return;
        }

        id parsed = [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingMutableContainers error:nil];
        if (!parsed) {
            completionHandler(data, response, error);
            return;
        }

        post_signed_worker(@"/account/info", @{ @"username": g_activeUser },
                           ^(BOOL ok, NSDictionary *info, NSString *errMsg) {
            (void)errMsg;
            if (!ok || !info) {
                completionHandler(data, response, error);
                return;
            }
            double bal = [info[@"balance"] doubleValue];
            NSString *accNo = [info[@"account_number"] isKindOfClass:[NSString class]] ? info[@"account_number"] : @"";
            NSString *holder = [info[@"full_name"] isKindOfClass:[NSString class]] ? info[@"full_name"] : @"";

            id patched = patch_balance_fields(parsed, bal, accNo, holder);
            NSData *outData = [NSJSONSerialization dataWithJSONObject:patched options:0 error:nil];
            completionHandler(outData ?: data, response, error);
        });
    });
}

__attribute__((constructor))
static void api_bridge_entry(void) {
    Class cls = [NSURLSession class];
    SEL sel = @selector(dataTaskWithRequest:completionHandler:);
    Method m = class_getInstanceMethod(cls, sel);
    if (m) {
        orig_dataTaskWithRequest = (orig_dataTask_t)method_getImplementation(m);
        method_setImplementation(m, (IMP)hooked_dataTaskWithRequest);
    }

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        NSString *u = [[NSUserDefaults standardUserDefaults] stringForKey:kPrefUser];
        NSString *p = [[NSUserDefaults standardUserDefaults] stringForKey:kPrefPass];
        if (u.length > 0 && p.length > 0) {
            NSString *deviceId = [[[UIDevice currentDevice] identifierForVendor] UUIDString] ?: @"";
            post_signed_worker(@"/auth-login", @{ @"username": u, @"password": p, @"device_id": deviceId },
                               ^(BOOL ok, NSDictionary *json, NSString *errMsg) {
                if (ok && json) {
                    g_activeUser = json[@"username"] ?: u;
                    g_fullName   = json[@"full_name"] ?: @"";
                    g_accNumber  = json[@"account_number"] ?: @"";
                    g_balance    = [json[@"balance"] doubleValue];
                    g_unlocked   = YES;
                } else {
                    g_unlocked = NO;
                    present_bridge_gate(errMsg);
                }
            });
        } else {
            present_bridge_gate(nil);
        }
    });
}
