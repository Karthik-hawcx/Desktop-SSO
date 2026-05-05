# NativeWebCrypto — Final UAK Lifecycle

_Author: Selva Kumaraswamy, CTO_

1. Create a non-extractable private key/User App Key (UAK) in the vault using X25519 if available, else ECDH P-256  
   1. Discard public key  
   2. Let the private key opaque handle be UAKOH  
2. Create a public-private key pair using the X25519 if available, else the ECDH P-256 algorithm  
   1. Derive a shared secret SS using Diffie-Hellman Key Exchange with the private key in the vault using the public key (Peer Public Key)  
   2. Discard the private key. Since we are doing DH with the UAK in the vault, we don’t need to store the private key; only the public key is required.  The SS is not visible in the developer mode.  
   3. Peer Public Key is used to derive a shared secret with the User App Key in the vault.  
3. Using this SS, derive the following keys: By using SS as the IKM (Input Keying Material) for HKDF, we anchor key derivation to the User App Key in the vault.  Without access to the User App Key, the following keys cannot be re-derived.  The salts provide separation between all the keys.  
   1. HKDF(SS, Salt0, INFO=Symmetrickey0) → Symmetric key SK0 not visible in the developer mode  
   2. HKDF(SS, Salt1, INFO=Symmetrickey2) → Symmetric key SK2 not visible in the developer mode  
   3. HKDF(SS, Salt2, INFO=HDS) → Hawcx Device Stamp (HDS) not visible in the developer mode  
4. Generate a public-private key (Pus- Prs) with Ed25519 and make the private key extractable → Prs private key, and Pus the public key and wrap the private key with SK0 as the encryption key, such that only the wrapped prs is visible to the JavaScript in the developer mode of the browser during execution, wrapped prs → combinedprs  
5. HKDF(SS, HASH(combinedprs), INFO=Symmetrickey1) → SK1 not visible in the developer mode  
6. Wrap using AES-GCM-256 the Salt0||info using SK1 as the encryption key → combinedsalt  
   1. Info \= useragent, os, Algorithm used(x25519+ed25519 or ECDH P-256+ECDSA), sdk version  
7. Wrap Pus||combinedsalt using AES-GCM-26 with SK2 as the encryption key → keyset  
8. Get the following information   
1. Browser useragent information → BUI  
2. OS type:  
9. Generate Device Fingerprint DFP \= SHA256(HDS||BUI||OStype)  
10.  Generate HASH-Index H(I) \= SHA256(Salt1||Salt2||SK2||combinedprs||Peer Public Key||SS||userid||domainName||DFP).  
11. Send   
    1. userid,   
    2. keyset,   
    3. and H(I) to the server  
12.  Store the following in IndexedDB  
    1. Salt1  
    2. Salt2  
    3. combinedprs  
    4. Peer Public Key  
    5. Userid  
    6. UAKOH  
    7. Algo type

     Login Steps

13.  Retrieve the stored values from the IndexedDB  
    1. Salt1  
    2. Salt2  
    3. combinedprs  
    4. Peer Public Key  
    5. Userid  
    6. UAKOH  
    7. Algo type  
14.  Regenerate the Shared Secret SS using the UAKOH, and Peer Public Key  
15.  Regenerate the following values using SS  
    1. HKDF(SS, Salt1, INFO=Symmetrickey2) → Symmetric key SK2 not visible in the developer mode  
    2. HKDF(SS, Salt2, INFO=HDS) → Hawcx Device Stamp (HDS) not visible in the developer mode  
16.  Regenerate Device Fingerprint DFP \= HASH(HDS||BUI||OStype)  
17.  Regenerate H(I) \= HASH(Salt1||Salt2||SK2||combinedprs||Peer Public Key||SS||userid||domainName||DFP)  
18. Send the   
    1. userid,   
    2. H(I),   
    3. and sk2 to the server  
19.  Server verifies and decrypts the keyset using sk2, sends combinedsalt and challenge M to the browser.  
20. HKDF(SS, HASH(combinedprs), INFO=Symmetrickey1) → SK1 not visible in the developer mode  
21.  Unwrap combinedsalt using SK1 and keep salt0 not visible in the developer mode. If the wrong combinedsalt was sent, it will fail decryption.  
    1. Get the info value and check useragent, os type match and use the appropriate algorithm x25519+ed25519  
22. HKDF(SS, Salt0, INFO=Symmetrickey0) → Symmetric key SK0 not visible in the developer mode  
23. Unwrap combinedprs using SK0  and load it to the Ed25519 for signing the message, keep the private key not visible in the developer mode.  
24. Append domainname to Mapp \= M||domainname  
25. Sign Mapp using Ed25519 and generate the signature  
26. Send the signature and Mapp to the server

