# LAB19_sec_android

## Phase 1 — Reconnaissance

L'APK contient une classe `BigBoss` avec une méthode native `stringFromJNI`.  
L'application utilise cette méthode pour déchiffrer un message secret selon un mot de passe spécifique.


## Phase 2 — Couche Java (DEX)

### Extraction avec JADX

```
jadx-gui snake.apk
```

Navigation : `com.pwnsec.snake`
<img width="1016" height="570" alt="image" src="https://github.com/user-attachments/assets/131293df-b882-441b-813d-2e4907d9d4ab" />
<img width="690" height="374" alt="image" src="https://github.com/user-attachments/assets/32542e63-432f-43d8-af95-4f893c4a3e1d" />

### `BigBoss.java`

```
public class BigBoss {
    static {
        System.loadLibrary("snake");
    }

    public BigBoss(String str) {
        String stringFromJNI = stringFromJNI(str);
        if (str.equals("Snaaaaaaaaaaaaaake")) {
            Log.d("BigBoss: ", hexToAscii(stringFromJNI));
        }
    }

    private String hexToAscii(String str) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < str.length(); i += 2) {
            sb.append((char) Integer.parseInt(str.substring(i, i + 2), 16));
        }
        return sb.toString();
    }

    public native String stringFromJNI(String str);
}
```

**Observation clé** :  
La méthode native est appelée avec la chaîne **`"Snaaaaaaaaaaaaaake"`** (le mot de passe).  
Le résultat (hexadécimal) est converti en ASCII puis affiché dans Logcat.


## Phase 3 — Couche native (libsnake.so)

### Chargement dans Ghidra

```
libsnake.so dans Ghidra
```

### Fonction `Java_com_pwnsec_snake_BigBoss_stringFromJNI`
<img width="724" height="339" alt="image" src="https://github.com/user-attachments/assets/677365ae-5db7-45b9-b5c4-a83e1f056130" />

La fonction vérifie la présence de **ptrace** (anti-debug) et de **Frida**, puis :

1. Récupère la clé passée en argument.
2. Ordonne 7 valeurs hexadécimales codées en dur dans un tableau local :

```
*puVar5 = 0xd61c63e46caf90fc;
puVar5[1] = 0x713d2e6bbefe14ed;
puVar5[2] = 0x7f7ed1ab899e5810;
puVar5[3] = 0x8eff3b2a59707b89;
puVar5[4] = 0x49faf60e043c7c0c;
puVar5[5] = 0x84e32734438d3f52;
puVar5[6] = 0x4a0dddb0d122fe69;
// Soit 7 × 8 = 56 octets
```

3. Appelle une fonction `Z` avec le buffer crypté et la clé.
4. Convertit le résultat en hexadécimal.

### Analyse de la fonction `Z`
<img width="818" height="397" alt="image" src="https://github.com/user-attachments/assets/a178725f-69ac-4681-b5e6-d7ed84a8857e" />

Ghidra nomme `Z` une fonction qui implémente **RC4** :

- Initialisation d'une table de 256 octets avec `S[i] = i`
- Deuxième boucle : clé répétée pour permuter `S` (KSA)
- Troisième boucle : génération du flux pseudo-aléatoire (PRGA) appliqué aux données

**Signatures RC4 repérées** :
```
j = (j + S[i] + key[i % keylen]) % 256
swap(S[i], S[j])
...
output = data[i] ^ S[(S[i] + S[j]) % 256]
```

## Phase 4 — Décryptage

### Script Python

```
import struct

values = [
    0xd61c63e46caf90fc,
    0x713d2e6bbefe14ed,
    0x7f7ed1ab899e5810,
    0x8eff3b2a59707b89,
    0x49faf60e043c7c0c,
    0x84e32734438d3f52,
    0x4a0dddb0d122fe69
]

enc = b''.join(struct.pack('<Q', v) for v in values)  # little-endian

def rc4(key: str, data: bytes) -> bytes:
    key_bytes = key.encode()
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key_bytes[i % len(key_bytes)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    
    i = j = 0
    out = []
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)

key = "Snaaaaaaaaaaaaaake"
plain = rc4(key, enc).decode()
print(plain)
```

**Flag :** `PWNSEC{W3'r3_N0t_T00l5_0f_The_g0v3rnm3n7_OR_4ny0n3_3ls3}`
