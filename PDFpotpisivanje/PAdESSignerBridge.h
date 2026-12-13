#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>

NS_ASSUME_NONNULL_BEGIN

@interface CertInfoObjC : NSObject
@property (nonatomic, assign) BOOL isNonRepudiation;
@property (nonatomic, copy) NSString *commonName;
@property (nonatomic, copy) NSString *organization;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *issuer;
@property (nonatomic, strong) NSDate *notAfter;
@end

typedef NSData * _Nullable (^RawSignCallback)(NSData *dataToSign, BOOL isDryRun, NSError * _Nullable *error);

@interface PAdESSignerBridge : NSObject

+ (nullable CertInfoObjC *)inspectCertificateDER:(NSData *)derData;

+ (BOOL)signPDFAtPath:(NSString *)inputPath
           outputPath:(NSString *)outputPath
       certificateDER:(NSData *)certDER
             addStamp:(BOOL)addStamp
         stampPNGData:(nullable NSData *)stampPNGData
               tsaURL:(nullable NSString *)tsaURL
         usedTSAOut:(NSString * _Nullable * _Nullable)usedTSAOut
         signCallback:(RawSignCallback)signCallback
                error:(NSError * _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END

