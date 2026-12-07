import{n as e}from"./rolldown-runtime.XkEPn9q7.js";import{A as t,C as n,D as r,N as i,O as a,V as o,h as s,j as c,t as l}from"./src.DYPAYXYZ.js";async function u(e){let o=new s(`-----BEGIN CERTIFICATE-----
MIICEDCCAbagAwIBAgIIXzqcIeB7RNgwCgYIKoZIzj0EAwIwPTEYMBYGA1UEAxMP
RXhhbXBsZSBSb290IENBMRQwEgYDVQQKEwtFeGFtcGxlIE9yZzELMAkGA1UEBhMC
VVMwHhcNMjYwMTAxMDAwMDAwWhcNMjcwMTAxMDAwMDAwWjA9MRgwFgYDVQQDEw93
d3cuZXhhbXBsZS5jb20xFDASBgNVBAoTC0V4YW1wbGUgT3JnMQswCQYDVQQGEwJV
UzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABGISS+ND1oThW3Ke/JkyECZRC6+R
nzT3l0z30BXye50uzdidSuCL0vWu/s3mU5kRDjM+3MuR3+HErbzgZJNxIKqjgZ8w
gZwwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYB
BQUHAwEwJwYDVR0RBCAwHoIPd3d3LmV4YW1wbGUuY29tggtleGFtcGxlLmNvbTAd
BgNVHQ4EFgQUAYDauPaM+5A4BQshHhNMjaTK3M8wHwYDVR0jBBgwFoAUNTf5oo+G
jsQ+pYY1LpN86FR89DEwCgYIKoZIzj0EAwIDSAAwRQIgL1IzTqALvBCd9He8SFXD
/tPMx8glYA2diQmSNLatff4CIQCtUTVx6CgmpWIFXGHkEjZD5DcFl3DBHXQsIAmA
t74Wgg==
-----END CERTIFICATE-----`);e.log(`subject:`,o.subject),e.log(`issuer:`,o.issuer),e.log(`serial:`,o.serialNumber),e.log(`valid from:`,o.notBefore.toISOString()),e.log(`valid to:`,o.notAfter.toISOString()),e.log(`signature algorithm:`,o.signatureAlgorithm),e.log(`public key:`,o.publicKey.algorithm),e.log(`common name:`,o.subjectName.getField(`CN`));let l=o.getExtension(n);e.log(`DNS names:`,l?.names.items.filter(e=>e.type===`dns`).map(e=>e.value));let u=o.getExtension(i);e.log(`is a CA:`,u?.ca??!1);let d=o.getExtension(a);e.log(`can sign:`,!!(d&&d.usages&r.digitalSignature));let f=o.getExtension(c);e.log(`TLS server:`,f?.usages.includes(t.serverAuth)??!1);let p=await o.getThumbprint(`SHA-256`);e.log(`SHA-256:`,Array.from(new Uint8Array(p),e=>e.toString(16).padStart(2,`0`)).join(`:`)),e.log(o.toString(`text`))}function d(){return(d=e((()=>{o(),l()})))()}d();export{u as default};