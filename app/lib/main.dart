import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';
import 'package:flutter/material.dart' as material;
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:pointycastle/export.dart';
import 'package:http/http.dart' as http;
import 'package:asn1lib/asn1lib.dart';
import 'package:uuid/uuid.dart';

var uuid = Uuid();

void main() {
  material.runApp(const MyApp());
}

AsymmetricKeyPair<RSAPublicKey, RSAPrivateKey> generateRSAKeyPair() {
  final secureRandom = FortunaRandom();
  final random = Random.secure();
  final seed = List<int>.generate(32, (_) => random.nextInt(256));
  secureRandom.seed(KeyParameter(Uint8List.fromList(seed)));

  final keyGen = RSAKeyGenerator()
    ..init(
      ParametersWithRandom(
        RSAKeyGeneratorParameters(BigInt.parse('65537'), 2048, 64),
        secureRandom,
      ),
    );

  return keyGen.generateKeyPair();
}

Uint8List rsaEncrypt(RSAPublicKey publicKey, Uint8List data) {
  final encryptor = OAEPEncoding(RSAEngine())
    ..init(true, PublicKeyParameter<RSAPublicKey>(publicKey));
  return encryptor.process(data);
}

Uint8List rsaDecrypt(RSAPrivateKey privateKey, Uint8List encryptedData) {
  final decryptor = OAEPEncoding(RSAEngine())
    ..init(false, PrivateKeyParameter<RSAPrivateKey>(privateKey));
  return decryptor.process(encryptedData);
}

String exportPublicKey(RSAPublicKey publicKey) {
  final n = publicKey.modulus!;
  final e = publicKey.exponent!;

  // Create RSA sequence (simple PKCS#1 format)
  final rsaPublicKeySeq = ASN1Sequence();
  rsaPublicKeySeq.add(ASN1Integer(n));
  rsaPublicKeySeq.add(ASN1Integer(e));

  return '-----BEGIN RSA PUBLIC KEY-----\n${base64.encode(rsaPublicKeySeq.encodedBytes)}\n-----END RSA PUBLIC KEY-----';
}

String exportPrivateKey(RSAPrivateKey privateKey) {
  final p = privateKey.p!;
  final q = privateKey.q!;
  final n = privateKey.modulus!;
  final d = privateKey.privateExponent!;
  final e = privateKey.publicExponent!;

  final rsaPrivateKeySeq = ASN1Sequence();
  rsaPrivateKeySeq.add(ASN1Integer(BigInt.zero));
  rsaPrivateKeySeq.add(ASN1Integer(n));
  rsaPrivateKeySeq.add(ASN1Integer(e));
  rsaPrivateKeySeq.add(ASN1Integer(d));
  rsaPrivateKeySeq.add(ASN1Integer(p));
  rsaPrivateKeySeq.add(ASN1Integer(q));
  final exp1 = d % (p - BigInt.one);
  rsaPrivateKeySeq.add(ASN1Integer(exp1));
  final exp2 = d % (q - BigInt.one);
  rsaPrivateKeySeq.add(ASN1Integer(exp2));
  final coef = q.modInverse(p);
  rsaPrivateKeySeq.add(ASN1Integer(coef));

  return '-----BEGIN RSA PRIVATE KEY-----\n${base64.encode(rsaPrivateKeySeq.encodedBytes)}\n-----END RSA PRIVATE KEY-----';
}

RSAPublicKey importPublicKey(String pem) {
  try {
    String cleanPem;
    bool isPkcs8 = false;

    if (pem.contains('-----BEGIN PUBLIC KEY-----')) {
      cleanPem = pem
          .replaceAll('-----BEGIN PUBLIC KEY-----', '')
          .replaceAll('-----END PUBLIC KEY-----', '')
          .replaceAll('\n', '')
          .replaceAll('\r', '')
          .replaceAll(' ', '')
          .trim();
      isPkcs8 = true;
    } else if (pem.contains('-----BEGIN RSA PUBLIC KEY-----')) {
      cleanPem = pem
          .replaceAll('-----BEGIN RSA PUBLIC KEY-----', '')
          .replaceAll('-----END RSA PUBLIC KEY-----', '')
          .replaceAll('\n', '')
          .replaceAll('\r', '')
          .replaceAll(' ', '')
          .trim();
      isPkcs8 = false;
    } else {
      throw Exception('Unrecognized key format');
    }

    final bytes = base64.decode(cleanPem);
    final parser = ASN1Parser(bytes);
    final outerSeq = parser.nextObject() as ASN1Sequence;

    if (isPkcs8) {
      if (outerSeq.elements.length < 2) {
        throw Exception('PKCS#8: Invalid structure - less than 2 elements');
      }

      if (outerSeq.elements[1] is! ASN1BitString) {
        throw Exception(
          'PKCS#8: Element 1 is not ASN1BitString, it is ${outerSeq.elements[1].runtimeType}',
        );
      }

      final rsaPublicKeyBitString = outerSeq.elements[1] as ASN1BitString;

      Uint8List rsaKeyBytes;
      try {
        rsaKeyBytes = rsaPublicKeyBitString.valueBytes();
      } catch (e) {
        final bitStringBytes = rsaPublicKeyBitString.encodedBytes;
        if (bitStringBytes.length > 4) {
          rsaKeyBytes = Uint8List.fromList(bitStringBytes.sublist(4));
        } else {
          throw Exception('BitString too small to contain RSA data');
        }
      }

      if (rsaKeyBytes.isEmpty) {
        throw Exception('PKCS#8: RSA key bytes are empty');
      }

      Uint8List actualRsaBytes = rsaKeyBytes;
      if (rsaKeyBytes.isNotEmpty && rsaKeyBytes[0] == 0x00) {
        actualRsaBytes = Uint8List.fromList(rsaKeyBytes.sublist(1));
      }

      final rsaParser = ASN1Parser(actualRsaBytes);
      final rsaSeq = rsaParser.nextObject() as ASN1Sequence;

      if (rsaSeq.elements.length < 2) {
        throw Exception('PKCS#8: RSA sequence has less than 2 elements');
      }

      final n = (rsaSeq.elements[0] as ASN1Integer).valueAsBigInteger;
      final e = (rsaSeq.elements[1] as ASN1Integer).valueAsBigInteger;
      return RSAPublicKey(n, e);
    } else {
      final n = (outerSeq.elements[0] as ASN1Integer).valueAsBigInteger;
      final e = (outerSeq.elements[1] as ASN1Integer).valueAsBigInteger;
      return RSAPublicKey(n, e);
    }
  } catch (e, stackTrace) {
    print('Detailed error importing public key: $e');
    print('Stack trace: $stackTrace');
    rethrow;
  }
}

RSAPrivateKey importPrivateKey(String pem) {
  final bytes = base64.decode(
    pem
        .replaceAll('-----BEGIN RSA PRIVATE KEY-----', '')
        .replaceAll('-----END RSA PRIVATE KEY-----', '')
        .replaceAll('\n', ''),
  );
  final parser = ASN1Parser(bytes);
  final rsaSeq = parser.nextObject() as ASN1Sequence;

  // Skip version (element 0)
  final n = (rsaSeq.elements[1] as ASN1Integer).valueAsBigInteger;
  final d = (rsaSeq.elements[3] as ASN1Integer).valueAsBigInteger;
  final p = (rsaSeq.elements[4] as ASN1Integer).valueAsBigInteger;
  final q = (rsaSeq.elements[5] as ASN1Integer).valueAsBigInteger;

  return RSAPrivateKey(n, d, p, q);
}

class MyApp extends material.StatelessWidget {
  const MyApp({super.key});

  @override
  material.Widget build(material.BuildContext context) {
    return material.MaterialApp(
      title: 'Secure Cryptography',
      theme: material.ThemeData(
        colorScheme: material.ColorScheme.fromSeed(
          seedColor: material.Colors.blueAccent,
        ),
        useMaterial3: true,
      ),
      home: const CryptoHomePage(),
    );
  }
}

class CryptoHomePage extends material.StatefulWidget {
  const CryptoHomePage({super.key});

  @override
  material.State<CryptoHomePage> createState() => CryptoHomePageState();
}

class CryptoHomePageState extends material.State<CryptoHomePage> {
  String _status = 'Waiting for action...';
  final String _userId = uuid.v5(Namespace.url.value, 'daviddguedes');
  String _message = '';
  String _clientPublicKey = '';
  String _serverPublicKey = '';
  final _storage = const FlutterSecureStorage();
  final _serverUrl = 'http://localhost:3000';

  @override
  void initState() {
    super.initState();
    _loadKeys();
  }

  Future<void> _loadKeys() async {
    final publicKeyStr = await _storage.read(key: 'clientPublicKeyPem');
    final serverKeyStr = await _storage.read(key: 'serverPublicKeyPem');

    if (publicKeyStr != null && serverKeyStr != null) {
      _clientPublicKey = publicKeyStr;
      _serverPublicKey = serverKeyStr;
      setState(() {
        _status = 'Keys loaded. Ready to send message.';
      });
    }
  }

  Future<void> _generateKeys() async {
    setState(() {
      _status = 'Generating client key pair...';
    });
    try {
      final keyPair = generateRSAKeyPair();
      final privateKey = keyPair.privateKey;
      final publicKey = keyPair.publicKey;

      _clientPublicKey = exportPublicKey(publicKey);
      final privateKeyPem = exportPrivateKey(privateKey);

      await _storage.write(key: 'clientPrivateKeyPem', value: privateKeyPem);
      await _storage.write(key: 'clientPublicKeyPem', value: _clientPublicKey);

      setState(() {
        _status = 'Client keys generated and saved. Now register with server.';
      });
    } catch (e) {
      setState(() {
        _status = 'Error generating keys: $e';
      });
    }
  }

  Future<void> _register() async {
    if (_clientPublicKey.isEmpty) {
      setState(() {
        _status = 'Generate client keys first.';
      });
      return;
    }

    setState(() {
      _status = 'Registering with server...';
    });

    try {
      final response = await http.post(
        Uri.parse('$_serverUrl/register'),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({
          'userId': _userId,
          'clientPublicKey': _clientPublicKey,
        }),
      );

      if (response.statusCode == 200) {
        final serverPublicKeyPem = jsonDecode(response.body)['serverPublicKey'];
        _serverPublicKey = serverPublicKeyPem;
        await _storage.write(
          key: 'serverPublicKeyPem',
          value: _serverPublicKey,
        );
        setState(() {
          _status = 'Registration successful. Server public key received.';
        });
      } else {
        setState(() {
          _status = 'Registration failed: ${response.body}';
        });
      }
    } catch (e) {
      setState(() {
        _status = 'Connection error: $e';
      });
    }
  }

  Future<void> _sendMessage(String message) async {
    if (_serverPublicKey.isEmpty) {
      setState(() {
        _status = 'Register with server first.';
      });
      return;
    }

    setState(() {
      _status = 'Encrypting and sending message...';
    });

    try {
      // final message = 'Hello, server! This is a secure message.';
      final serverPublicKey = importPublicKey(_serverPublicKey);
      final encryptedBytes = rsaEncrypt(
        serverPublicKey,
        Uint8List.fromList(utf8.encode(message)),
      );

      final response = await http.post(
        Uri.parse('$_serverUrl/message'),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({
          'userId': _userId,
          'encryptedMessage': base64.encode(encryptedBytes),
        }),
      );

      if (response.statusCode == 200) {
        final encryptedResponse = jsonDecode(
          response.body,
        )['encryptedResponse'];
        final decryptedResponse = await _decryptMessage(encryptedResponse);
        setState(() {
          _status = 'Message sent and response received:\n$decryptedResponse';
        });
      } else {
        setState(() {
          _status = 'Failed to send message: ${response.body}';
        });
      }
    } catch (e) {
      material.debugPrint('Error sending message: $e');
      setState(() {
        _status = 'Error sending message: $e';
      });
    }
  }

  Future<String> _decryptMessage(String encryptedMessage) async {
    try {
      final privateKeyPem = await _storage.read(key: 'clientPrivateKeyPem');
      if (privateKeyPem == null) {
        return 'Private key not found to decrypt response.';
      }
      final privateKey = importPrivateKey(privateKeyPem);
      final decryptedBytes = rsaDecrypt(
        privateKey,
        base64.decode(encryptedMessage),
      );
      return utf8.decode(decryptedBytes);
    } catch (e) {
      return 'Error decrypting response: $e';
    }
  }

  @override
  material.Widget build(material.BuildContext context) {
    return material.Scaffold(
      appBar: material.AppBar(
        title: const material.Text('Secure Communication'),
        backgroundColor: material.Theme.of(context).colorScheme.inversePrimary,
      ),
      body: material.Padding(
        padding: const material.EdgeInsets.all(16.0),
        child: material.Column(
          crossAxisAlignment: material.CrossAxisAlignment.stretch,
          children: <material.Widget>[
            material.Card(
              elevation: 4,
              child: material.Padding(
                padding: const material.EdgeInsets.all(16.0),
                child: material.Text(
                  'Status: $_status',
                  style: const material.TextStyle(fontSize: 16),
                ),
              ),
            ),
            const material.SizedBox(height: 20),
            material.ElevatedButton(
              onPressed: _generateKeys,
              child: const material.Text('1. Generate Client Keys'),
            ),
            const material.SizedBox(height: 10),
            material.ElevatedButton(
              onPressed: _register,
              child: const material.Text('2. Register with Server'),
            ),
            const material.SizedBox(height: 10),
            material.TextField(
              decoration: material.InputDecoration(
                border: material.OutlineInputBorder(),
                hintText: 'Enter a text...',
              ),
              onChanged: (value) {
                setState(() {
                  _message = value;
                });
              },
            ),
            material.ElevatedButton(
              onPressed: () {
                _sendMessage(_message);
              },
              child: const material.Text('3. Send Encrypted Message'),
            ),
          ],
        ),
      ),
    );
  }
}
