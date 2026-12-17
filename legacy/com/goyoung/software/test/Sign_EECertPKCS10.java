package com.goyoung.software.test;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Security;
import java.security.SignatureException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
;
import java.util.Calendar;
import java.util.Date;
import java.util.Random;

import javax.security.auth.x500.X500Principal;

import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.jce.PKCS10CertificationRequest;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.x509.X509V3CertificateGenerator;
import org.bouncycastle.x509.extension.AuthorityKeyIdentifierStructure;

public class Sign_EECertPKCS10 {

    public static void main(String[] args) throws InvalidKeyException, IllegalStateException,
            NoSuchProviderException, NoSuchAlgorithmException,
            SignatureException, IOException, InvalidKeySpecException, CertificateException {
        Security.addProvider(new BouncyCastleProvider());

        File csrFile = new File("dc-certreq.p10.bin");
        BufferedInputStream bis1 = new BufferedInputStream(new FileInputStream(csrFile));

        byte[] csryBytes = new byte[(int) csrFile.length()];
        bis1.read(csryBytes);
        bis1.close();

        PKCS10CertificationRequest csr = new PKCS10CertificationRequest(csryBytes);

        File privKeyFile = new File("./test-sub-ca-priv.der");
        BufferedInputStream bis = new BufferedInputStream(new FileInputStream(privKeyFile));

        byte[] privKeyBytes = new byte[(int) privKeyFile.length()];
        bis.read(privKeyBytes);
        bis.close();
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        KeySpec ks = new PKCS8EncodedKeySpec(privKeyBytes);
        RSAPrivateKey caPrivKey = (RSAPrivateKey) keyFactory.generatePrivate(ks);

        // load the Root CA Cert for using for AKI
        FileInputStream fis = new FileInputStream("./test-sub-ca.cer");
        BufferedInputStream bis2 = new BufferedInputStream(fis);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate RootCACert = (X509Certificate) cf.generateCertificate(bis2);
        AuthorityKeyIdentifierStructure AKI = new AuthorityKeyIdentifierStructure(RootCACert);


        Calendar cal = Calendar.getInstance();

        // cal.add(cal.getTime());
        Date startDate = cal.getTime();
        Date expiryDate = cal.getTime();

        expiryDate.setYear((expiryDate.getYear() + 15));

        BigInteger serialNumber = new BigInteger(256, new Random());


        X509V3CertificateGenerator certGen = new X509V3CertificateGenerator();
        X500Principal sName = new X500Principal(csr.getCertificationRequestInfo().getSubject().toString());
        X500Principal iName = new X500Principal("CN=ACME Issuing CA, OU=ACME Certification Authority, O=ACME Inc, C=US");

        certGen.setSerialNumber(serialNumber);
        certGen.setIssuerDN(iName);
        certGen.setNotBefore(startDate);
        certGen.setNotAfter(expiryDate);
        certGen.setSubjectDN(sName); // note: same as issuer
        certGen.setPublicKey(csr.getPublicKey());
        certGen.setSignatureAlgorithm("SHA256WithRSA");

        // add KeyUsage flags
        KeyUsage ku = new KeyUsage(KeyUsage.digitalSignature | KeyUsage.nonRepudiation);
        //X509Extension kue = new X509Extension(false, new DEROctetString(ku));

        certGen.addExtension(X509Extensions.KeyUsage, true, ku);

        certGen.addExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(false));


        GeneralName subjectAlternativeNames[] = {new GeneralName(GeneralName.dNSName, "ad.dev"), new GeneralName(GeneralName.dNSName, "dc-us-west1-a-1d45.ad.dev"), new GeneralName(GeneralName.dNSName, "dc-us-west1-b-1d45.ad.dev"), new GeneralName(GeneralName.dNSName, "dc-us-west1-c-1d45.ad.dev")};


        DERSequence subjectAlternativeNamesExtension = new DERSequence(subjectAlternativeNames);
        certGen.addExtension(X509Extensions.SubjectAlternativeName, false, subjectAlternativeNamesExtension);

        X509Certificate cert = certGen.generate(caPrivKey, "BC");

        System.out.println(cert);

        FileOutputStream fos = new FileOutputStream("./dc-certreq.cer");
        fos.write(cert.getEncoded());
        fos.close();

        FileOutputStream fos2 = new FileOutputStream("./dc-certreq.der");
        fos2.write(csr.getPublicKey().getEncoded());
        fos2.close();
    }

}
