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

// Đổi thành username tài khoản bạn đã tạo trên trang /admin
static NSString *const kBoundUsername = @"khach01";

// Từ khóa nhận diện API lấy thông tin tài khoản / số dư (cập nhật thêm sau khi xem log)
static NSArray<NSString *> *kAccountPathKeywords(void) {
    return @[ @"balance", @"account", @"wallet", @"summary", @"profile" ];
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

static void fetch_worker_account(void (^done)(NSDictionary *info)) {
    NSURL *url = [NSURL URLWithString:[kWorkerBaseURL stringByAppendingString:@"/account/info"]];
    NSDictionary *payload = @{ @"username": kBoundUsername ?: @"" };
    NSData *bodyData = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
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
            if (done) done(nil);
            return;
        }
        id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if ([obj isKindOfClass:[NSDictionary class]] && [obj[@"ok"] boolValue]) {
            if (done) done((NSDictionary *)obj);
        } else {
            if (done) done(nil);
        }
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
        if (error || !data || !url_matches_account_api(urlStr)) {
            completionHandler(data, response, error);
            return;
        }

        id parsed = [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingMutableContainers error:nil];
        if (!parsed) {
            completionHandler(data, response, error);
            return;
        }

        fetch_worker_account(^(NSDictionary *info) {
            if (!info) {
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
static void api_bridge_init(void) {
    Class cls = [NSURLSession class];
    SEL sel = @selector(dataTaskWithRequest:completionHandler:);
    Method m = class_getInstanceMethod(cls, sel);
    if (m) {
        orig_dataTaskWithRequest = (orig_dataTask_t)method_getImplementation(m);
        method_setImplementation(m, (IMP)hooked_dataTaskWithRequest);
    }
}