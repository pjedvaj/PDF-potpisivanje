#import "PAdESSignerBridge.h"
#include <podofo/podofo.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/ts.h>
#include <openssl/sha.h>
#include <ctime>

using namespace PoDoFo;

@implementation CertInfoObjC
@end

static NSData *FetchTSAToken(NSString *tsaURL, const unsigned char *sigBytes, size_t sigLen) {
    if (!tsaURL || tsaURL.length == 0) return nil;

    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(sigBytes, sigLen, digest);

    TS_REQ *tsReq = TS_REQ_new();
    TS_REQ_set_version(tsReq, 1);

    TS_MSG_IMPRINT *imprint = TS_MSG_IMPRINT_new();
    X509_ALGOR *algo = X509_ALGOR_new();
    X509_ALGOR_set0(algo, OBJ_nid2obj(NID_sha256), V_ASN1_NULL, nullptr);
    TS_MSG_IMPRINT_set_algo(imprint, algo);
    TS_MSG_IMPRINT_set_msg(imprint, digest, SHA256_DIGEST_LENGTH);
    TS_REQ_set_msg_imprint(tsReq, imprint);
    TS_REQ_set_cert_req(tsReq, 1);

    unsigned char *reqDER = nullptr;
    int reqLen = i2d_TS_REQ(tsReq, &reqDER);
    TS_MSG_IMPRINT_free(imprint);
    X509_ALGOR_free(algo);
    TS_REQ_free(tsReq);

    if (reqLen <= 0 || !reqDER) return nil;
    NSData *reqData = [NSData dataWithBytes:reqDER length:reqLen];
    OPENSSL_free(reqDER);

    NSURL *url = [NSURL URLWithString:tsaURL];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = @"POST";
    [request setValue:@"application/timestamp-query" forHTTPHeaderField:@"Content-Type"];
    request.HTTPBody = reqData;
    request.timeoutInterval = 5.0;

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSData *respData = nil;

    NSURLSessionDataTask *task = [[NSURLSession sharedSession] dataTaskWithRequest:request completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;
        if (!error && http.statusCode == 200 && data.length > 0) {
            respData = data;
        }
        dispatch_semaphore_signal(sem);
    }];
    [task resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));

    if (!respData) return nil;

    const unsigned char *rp = (const unsigned char *)respData.bytes;
    TS_RESP *tsResp = d2i_TS_RESP(nullptr, &rp, respData.length);
    if (!tsResp) return nil;

    PKCS7 *token = TS_RESP_get_token(tsResp);
    if (!token) {
        TS_RESP_free(tsResp);
        return nil;
    }

    unsigned char *tokDER = nullptr;
    int tokLen = i2d_PKCS7(token, &tokDER);
    TS_RESP_free(tsResp);

    if (tokLen <= 0 || !tokDER) return nil;
    NSData *tokenData = [NSData dataWithBytes:tokDER length:tokLen];
    OPENSSL_free(tokDER);
    return tokenData;
}
@implementation PAdESSignerBridge

+ (nullable CertInfoObjC *)inspectCertificateDER:(NSData *)derData {
    const unsigned char *p = (const unsigned char *)derData.bytes;
    X509 *x509 = d2i_X509(nullptr, &p, derData.length);
    if (!x509) return nil;

    CertInfoObjC *info = [[CertInfoObjC alloc] init];

    uint32_t ku = X509_get_key_usage(x509);
    info.isNonRepudiation = (ku & KU_NON_REPUDIATION) != 0;

    X509_NAME *subj = X509_get_subject_name(x509);
    info.commonName = [self extractNID:NID_commonName fromName:subj] ?: @"Nepoznato";
    info.organization = [self extractNID:NID_organizationName fromName:subj] ?: @"";
    info.title = [self extractNID:NID_title fromName:subj] ?: @"";

    X509_NAME *issuer = X509_get_issuer_name(x509);
    info.issuer = [self extractNID:NID_commonName fromName:issuer] ?: @"";

    const ASN1_TIME *notAfter = X509_get0_notAfter(x509);
    struct tm tm_time;
    if (ASN1_TIME_to_tm(notAfter, &tm_time)) {
        time_t t = timegm(&tm_time);
        info.notAfter = [NSDate dateWithTimeIntervalSince1970:t];
    } else {
        info.notAfter = [NSDate date];
    }

    X509_free(x509);
    return info;
}

+ (nullable NSString *)extractNID:(int)nid fromName:(X509_NAME *)name {
    int idx = X509_NAME_get_index_by_NID(name, nid, -1);
    if (idx < 0) return nil;
    X509_NAME_ENTRY *entry = X509_NAME_get_entry(name, idx);
    ASN1_STRING *data = X509_NAME_ENTRY_get_data(entry);
    unsigned char *utf8 = nullptr;
    int len = ASN1_STRING_to_UTF8(&utf8, data);
    if (len <= 0 || !utf8) return nil;
    NSString *res = [[NSString alloc] initWithBytes:utf8 length:len encoding:NSUTF8StringEncoding];
    OPENSSL_free(utf8);
    return res;
}

+ (BOOL)signPDFAtPath:(NSString *)inputPath
           outputPath:(NSString *)outputPath
       certificateDER:(NSData *)certDER
             addStamp:(BOOL)addStamp
         stampPNGData:(nullable NSData *)stampPNGData
               tsaURL:(nullable NSString *)tsaURL
         usedTSAOut:(NSString * _Nullable * _Nullable)usedTSAOut
         signCallback:(RawSignCallback)signCallback
                error:(NSError * _Nullable * _Nullable)error {
    try {
        NSFileManager *fm = [NSFileManager defaultManager];
        if ([fm fileExistsAtPath:outputPath]) {
            [fm removeItemAtPath:outputPath error:nil];
        }
        if (![fm copyItemAtPath:inputPath toPath:outputPath error:error]) {
            return NO;
        }

        PdfMemDocument doc;
        doc.Load(outputPath.UTF8String);

        auto &pages = doc.GetPages();
        PdfPage *targetPage = nullptr;
        PoDoFo::Rect sigRect(0, 0, 0, 0);

        if (addStamp) {
            PdfPage &lastPage = pages.GetPageAt(pages.GetCount() - 1);
            PoDoFo::Rect mediaBox = lastPage.GetMediaBox();
            double w = mediaBox.Width;
            double h = mediaBox.Height;

            targetPage = &pages.CreatePage(PoDoFo::Rect(0, 0, w, h));

            double boxX1 = 50.0;
            double boxY1 = (h - 50.0) - 95.0;
            sigRect = PoDoFo::Rect(boxX1, boxY1, 380.0, 95.0);
        } else {
            targetPage = &pages.GetPageAt(pages.GetCount() - 1);
        }

        auto &sigField = targetPage->CreateField<PdfSignature>("Potpis1", sigRect);
        sigField.SetSignatureReason(PdfString("Elektronički potpis"));
        sigField.SetSignatureDate(PdfDate::LocalNow());

        if (addStamp && stampPNGData != nil) {
            auto image = doc.CreateImage();
            image->LoadFromBuffer(bufferview((const char *)stampPNGData.bytes, stampPNGData.length));

            auto xobj = doc.CreateXObjectForm(PoDoFo::Rect(0, 0, 380.0, 95.0));
            PdfPainter painter;
            painter.SetCanvas(*xobj);
            painter.DrawImage(*image, 0, 0, 380.0 / image->GetWidth(), 95.0 / image->GetHeight());
            painter.FinishDrawing();

            sigField.MustGetWidget().SetAppearanceStream(*xobj);
        }

        __block bool didApplyTSA = false;
        __block PdfSignerCms *signerPtr = nullptr;

        PdfSignerCmsParams params;
        params.SignatureType = PdfSignatureType::PAdES_B;
        params.Hashing = PdfHashingAlgorithm::SHA256;
        params.Flags = PdfSignerCmsFlags::ServiceDoDryRun;

        params.SigningService = ^(bufferview hashToSign, bool dryrun, charbuff &signedHash) {
            NSData *data = [NSData dataWithBytes:hashToSign.data() length:hashToSign.size()];
            NSError *cbErr = nil;
            NSData *sig = signCallback(data, dryrun ? YES : NO, &cbErr);
            if (!sig) {
                throw std::runtime_error(cbErr ? cbErr.localizedDescription.UTF8String : "Greška pri potpisivanju na kartici.");
            }
            signedHash.assign((const char *)sig.bytes, sig.length);
        };

        if (tsaURL && tsaURL.length > 0) {
            params.SignedHashHandler = ^(bufferview signedHash, bool dryrun) {
                if (!signerPtr || dryrun) return;
                NSData *tok = FetchTSAToken(tsaURL, (const unsigned char *)signedHash.data(), signedHash.size());
                if (tok && tok.length > 0) {
                    signerPtr->AddAttribute("1.2.840.113549.1.9.16.2.14", bufferview((const char *)tok.bytes, tok.length));
                    didApplyTSA = true;
                }
            };
        }

        bufferview certView((const char *)certDER.bytes, certDER.length);
        PdfSignerCms signer(certView, params);
        if (tsaURL && tsaURL.length > 0) {
            signer.ReserveAttributeSize(8192);
        }
        signerPtr = &signer;

        FileStreamDevice outDevice(outputPath.UTF8String, FileMode::Open);
        PoDoFo::SignDocument(doc, outDevice, signer, sigField);

        if (usedTSAOut && didApplyTSA) {
            *usedTSAOut = tsaURL;
        }

        return YES;
    } catch (const std::exception &ex) {
        if (error) {
            *error = [NSError errorWithDomain:@"PAdESSignerError"
                                         code:100
                                     userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithUTF8String:ex.what()]}];
        }
        return NO;
    }
}

@end

