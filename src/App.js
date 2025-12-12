import React, { useState } from 'react';
import { Lock, Unlock, Shield, Copy, Check, RefreshCw, Key, Zap, Cpu, Fingerprint, Eye, EyeOff } from 'lucide-react';

const CryptoDemo = () => {
  // State untuk AES
  const [activeTab, setActiveTab] = useState('aes');
  const [aesInput, setAesInput] = useState('');
  const [aesKey, setAesKey] = useState('');
  const [aesResult, setAesResult] = useState('');
  const [aesMode, setAesMode] = useState('encrypt');
  
  // State untuk RSA
  const [rsaInput, setRsaInput] = useState('');
  const [rsaPublicKey, setRsaPublicKey] = useState('');
  const [rsaPrivateKey, setRsaPrivateKey] = useState('');
  const [rsaResult, setRsaResult] = useState('');
  const [rsaMode, setRsaMode] = useState('encrypt');
  
  // State UI
  const [copied, setCopied] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [showAESKey, setShowAESKey] = useState(false);
  const [showRSAPrivateKey, setShowRSAPrivateKey] = useState(false);
  const [encryptionAnimation, setEncryptionAnimation] = useState(false);

  // Fungsi utilitas untuk konversi
  const stringToBytes = (str) => new TextEncoder().encode(str);
  const bytesToString = (bytes) => new TextDecoder().decode(bytes);
  const bytesToHex = (bytes) => Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
  const hexToBytes = (hex) => new Uint8Array(hex.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));
  const bytesToBase64 = (bytes) => btoa(String.fromCharCode(...bytes));
  const base64ToBytes = (base64) => Uint8Array.from(atob(base64), c => c.charCodeAt(0));

  // ============ AES Implementation ============
  const generateAESKey = async () => {
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );
    const exported = await crypto.subtle.exportKey('raw', key);
    const keyHex = bytesToHex(new Uint8Array(exported));
    setAesKey(keyHex);
    return keyHex;
  };

  const importAESKey = async (keyHex) => {
    const keyBytes = hexToBytes(keyHex);
    return await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'AES-GCM' },
      false,
      ['encrypt', 'decrypt']
    );
  };

  const encryptAES = async () => {
    try {
      if (!aesInput) {
        setAesResult('Error: Masukkan teks yang akan dienkripsi');
        return;
      }
      if (!aesKey) {
        setAesResult('Error: Generate atau masukkan kunci terlebih dahulu');
        return;
      }

      const key = await importAESKey(aesKey);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const data = stringToBytes(aesInput);
      
      const encrypted = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv },
        key,
        data
      );
      
      const combined = new Uint8Array(iv.length + encrypted.byteLength);
      combined.set(iv);
      combined.set(new Uint8Array(encrypted), iv.length);
      
      setAesResult(bytesToBase64(combined));
    } catch (error) {
      setAesResult('Error: ' + error.message);
    }
  };

  const decryptAES = async () => {
    try {
      if (!aesInput) {
        setAesResult('Error: Masukkan ciphertext yang akan didekripsi');
        return;
      }
      if (!aesKey) {
        setAesResult('Error: Masukkan kunci terlebih dahulu');
        return;
      }

      const key = await importAESKey(aesKey);
      const combined = base64ToBytes(aesInput);
      const iv = combined.slice(0, 12);
      const ciphertext = combined.slice(12);
      
      const decrypted = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: iv },
        key,
        ciphertext
      );
      
      setAesResult(bytesToString(new Uint8Array(decrypted)));
    } catch (error) {
      setAesResult('Error: Dekripsi gagal. Pastikan kunci dan ciphertext benar.');
    }
  };

  // ============ RSA Implementation ============
  const generateRSAKeys = async () => {
    const keyPair = await crypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256'
      },
      true,
      ['encrypt', 'decrypt']
    );
    
    const publicKey = await crypto.subtle.exportKey('spki', keyPair.publicKey);
    const privateKey = await crypto.subtle.exportKey('pkcs8', keyPair.privateKey);
    
    setRsaPublicKey(bytesToBase64(new Uint8Array(publicKey)));
    setRsaPrivateKey(bytesToBase64(new Uint8Array(privateKey)));
  };

  const importRSAPublicKey = async (base64Key) => {
    const keyData = base64ToBytes(base64Key);
    return await crypto.subtle.importKey(
      'spki',
      keyData,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      false,
      ['encrypt']
    );
  };

  const importRSAPrivateKey = async (base64Key) => {
    const keyData = base64ToBytes(base64Key);
    return await crypto.subtle.importKey(
      'pkcs8',
      keyData,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      false,
      ['decrypt']
    );
  };

  const encryptRSA = async () => {
    try {
      if (!rsaInput) {
        setRsaResult('Error: Masukkan teks yang akan dienkripsi');
        return;
      }
      if (!rsaPublicKey) {
        setRsaResult('Error: Generate atau masukkan public key terlebih dahulu');
        return;
      }

      const publicKey = await importRSAPublicKey(rsaPublicKey);
      const data = stringToBytes(rsaInput);
      
      const encrypted = await crypto.subtle.encrypt(
        { name: 'RSA-OAEP' },
        publicKey,
        data
      );
      
      setRsaResult(bytesToBase64(new Uint8Array(encrypted)));
    } catch (error) {
      setRsaResult('Error: ' + error.message);
    }
  };

  const decryptRSA = async () => {
    try {
      if (!rsaInput) {
        setRsaResult('Error: Masukkan ciphertext yang akan didekripsi');
        return;
      }
      if (!rsaPrivateKey) {
        setRsaResult('Error: Masukkan private key terlebih dahulu');
        return;
      }

      const privateKey = await importRSAPrivateKey(rsaPrivateKey);
      const ciphertext = base64ToBytes(rsaInput);
      
      const decrypted = await crypto.subtle.decrypt(
        { name: 'RSA-OAEP' },
        privateKey,
        ciphertext
      );
      
      setRsaResult(bytesToString(new Uint8Array(decrypted)));
    } catch (error) {
      setRsaResult('Error: Dekripsi gagal. Pastikan kunci dan ciphertext benar.');
    }
  };

  const copyToClipboard = (text, label) => {
    navigator.clipboard.writeText(text);
    setCopied(label);
    setTimeout(() => setCopied(''), 2000);
  };

  const handleAction = async (mode, encryptFunc, decryptFunc) => {
    try {
      setIsLoading(true);
      setEncryptionAnimation(true);
      if (mode === 'encrypt') {
        await encryptFunc();
      } else {
        await decryptFunc();
      }
    } catch (error) {
      console.error('Error:', error);
    } finally {
      setIsLoading(false);
      setTimeout(() => setEncryptionAnimation(false), 500);
    }
  };

  const handleAesAction = async () => {
    await handleAction(aesMode, encryptAES, decryptAES);
  };

  const handleRsaAction = async () => {
    await handleAction(rsaMode, encryptRSA, decryptRSA);
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-purple-900 via-blue-900 to-indigo-900 relative overflow-hidden">
      {/* Animated Background Shapes */}
      <div className="floating-shapes">
        <div className="shape shape-1"></div>
        <div className="shape shape-2"></div>
        <div className="shape shape-3"></div>
      </div>
      
      <div className="max-w-4xl mx-auto p-6 relative z-10">
        {/* Header */}
        <div className="text-center mb-12 animate-fade-in">
          <div className="flex items-center justify-center gap-3 mb-6">
            <div className="p-3 bg-gradient-to-br from-purple-500 to-pink-500 rounded-full shadow-lg animate-float">
              <Shield className="w-8 h-8 text-white" />
            </div>
            <h1 className="text-5xl font-bold bg-gradient-to-r from-purple-400 to-pink-400 bg-clip-text text-transparent">
              CryptoVault
            </h1>
            <div className="p-3 bg-gradient-to-br from-blue-500 to-cyan-500 rounded-full shadow-lg animate-float" style={{animationDelay: '1s'}}>
              <Zap className="w-8 h-8 text-white" />
            </div>
          </div>
          <p className="text-gray-300 text-lg font-light">Advanced Encryption & Decryption Platform</p>
          <div className="flex items-center justify-center gap-4 mt-4">
            <div className="flex items-center gap-2 text-sm text-gray-400">
              <Cpu className="w-4 h-4" />
              <span>AES-256</span>
            </div>
            <div className="flex items-center gap-2 text-sm text-gray-400">
              <Fingerprint className="w-4 h-4" />
              <span>RSA-2048</span>
            </div>
          </div>
        </div>

        {/* Tab Navigation */}
        <div className="bg-white bg-opacity-10 backdrop-filter backdrop-blur-lg rounded-2xl p-2 mb-8 border border-white border-opacity-20">
          <div className="flex">
            <button
              onClick={() => setActiveTab('aes')}
              className={`flex-1 py-4 px-6 text-sm font-semibold transition-all duration-300 rounded-xl ${
                activeTab === 'aes'
                  ? 'bg-gradient-to-r from-purple-500 to-pink-500 text-white shadow-lg'
                  : 'text-gray-300 hover:text-white hover:bg-white hover:bg-opacity-10'
              }`}
            >
              <Key className="inline w-5 h-5 mr-2" />
              AES Encryption
            </button>
            <button
              onClick={() => setActiveTab('rsa')}
              className={`flex-1 py-4 px-6 text-sm font-semibold transition-all duration-300 rounded-xl ${
                activeTab === 'rsa'
                  ? 'bg-gradient-to-r from-purple-500 to-pink-500 text-white shadow-lg'
                  : 'text-gray-300 hover:text-white hover:bg-white hover:bg-opacity-10'
              }`}
            >
              <Lock className="inline w-5 h-5 mr-2" />
              RSA Encryption
            </button>
          </div>
        </div>

        {/* Content Area */}
        <div className="bg-white bg-opacity-10 backdrop-filter backdrop-blur-lg rounded-2xl p-8 border border-white border-opacity-20">
          {/* AES Tab */}
          {activeTab === 'aes' && (
            <div className={`space-y-6 ${encryptionAnimation ? 'animate-pulse' : ''}`}>
              {/* Mode Selection */}
              <div className="flex gap-2 p-2 bg-white bg-opacity-5 rounded-xl">
                <button
                  onClick={() => setAesMode('encrypt')}
                  className={`flex-1 py-3 px-4 text-sm font-semibold rounded-lg transition-all duration-300 ${
                    aesMode === 'encrypt'
                      ? 'bg-gradient-to-r from-green-500 to-emerald-500 text-white shadow-lg'
                      : 'text-gray-300 hover:text-white hover:bg-white hover:bg-opacity-10'
                  }`}
                >
                  <Lock className="inline w-4 h-4 mr-2" />
                  Encrypt
                </button>
                <button
                  onClick={() => setAesMode('decrypt')}
                  className={`flex-1 py-3 px-4 text-sm font-semibold rounded-lg transition-all duration-300 ${
                    aesMode === 'decrypt'
                      ? 'bg-gradient-to-r from-blue-500 to-cyan-500 text-white shadow-lg'
                      : 'text-gray-300 hover:text-white hover:bg-white hover:bg-opacity-10'
                  }`}
                >
                  <Unlock className="inline w-4 h-4 mr-2" />
                  Decrypt
                </button>
              </div>

              {/* Input Field */}
              <div>
                <label className="block text-sm font-semibold text-gray-200 mb-3">
                  {aesMode === 'encrypt' ? '📝 Message to Encrypt' : '🔓 Ciphertext to Decrypt'}
                </label>
                <textarea
                  value={aesInput}
                  onChange={(e) => setAesInput(e.target.value)}
                  placeholder={aesMode === 'encrypt' ? 'Enter your secret message...' : 'Enter encrypted ciphertext...'}
                  className="w-full px-4 py-3 bg-white bg-opacity-5 backdrop-filter backdrop-blur-lg border border-white border-opacity-10 rounded-xl text-white placeholder-gray-400 resize-none h-32 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-purple-500 focus:border-transparent transition-all"
                />
              </div>

              {/* Key Field */}
              <div>
                <div className="flex justify-between items-center mb-3">
                  <label className="block text-sm font-semibold text-gray-200">🔑 Secret Key</label>
                  <button
                    onClick={generateAESKey}
                    className="text-xs text-purple-400 hover:text-purple-300 flex items-center gap-2 font-medium transition-colors"
                  >
                    <RefreshCw className="w-3 h-3" /> Generate Key
                  </button>
                </div>
                <div className="relative">
                  <input
                    type={showAESKey ? 'text' : 'password'}
                    value={aesKey}
                    onChange={(e) => setAesKey(e.target.value)}
                    placeholder="Enter 64-character hex key"
                    className="w-full px-4 py-3 pr-12 bg-white bg-opacity-5 backdrop-filter backdrop-blur-lg border border-white border-opacity-10 rounded-xl text-white placeholder-gray-400 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-purple-500 focus:border-transparent transition-all"
                  />
                  {aesKey && (
                    <button
                      onClick={() => setShowAESKey(!showAESKey)}
                      className="absolute right-3 top-3 text-gray-400 hover:text-white transition-colors"
                    >
                      {showAESKey ? <EyeOff className="w-5 h-5" /> : <Eye className="w-5 h-5" />}
                    </button>
                  )}
                </div>
              </div>

              {/* Action Button */}
              <button
                onClick={handleAesAction}
                disabled={isLoading}
                className="w-full py-4 bg-gradient-to-r from-purple-500 to-pink-500 hover:from-purple-600 hover:to-pink-600 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold text-base rounded-xl transition-all duration-300 transform hover:scale-105 flex items-center justify-center gap-3 shadow-lg"
              >
                {isLoading ? (
                  <>
                    <RefreshCw className="w-5 h-5 animate-spin" />
                    <span>Processing...</span>
                  </>
                ) : aesMode === 'encrypt' ? (
                  <>
                    <Lock className="w-5 h-5" />
                    <span>Encrypt Message</span>
                  </>
                ) : (
                  <>
                    <Unlock className="w-5 h-5" />
                    <span>Decrypt Message</span>
                  </>
                )}
              </button>

              {/* Result */}
              {aesResult && (
                <div className="pt-2">
                  <div className="flex justify-between items-center mb-3">
                    <label className="block text-sm font-semibold text-gray-200">
                      {aesResult.startsWith('Error:') ? '❌ Error' : '✅ Result'}
                    </label>
                    <button
                      onClick={() => copyToClipboard(aesResult, 'aes')}
                      className="text-xs text-purple-400 hover:text-purple-300 flex items-center gap-2 font-medium transition-colors"
                    >
                      {copied === 'aes' ? (
                        <>
                          <Check className="w-4 h-4" /> Copied!
                        </>
                      ) : (
                        <>
                          <Copy className="w-4 h-4" /> Copy
                        </>
                      )}
                    </button>
                  </div>
                  <div className={`p-4 rounded-xl text-sm font-mono break-all ${
                    aesResult.startsWith('Error:') 
                      ? 'bg-red-500 bg-opacity-20 border border-red-500 border-opacity-30 text-red-300' 
                      : 'bg-green-500 bg-opacity-20 border border-green-500 border-opacity-30 text-green-300'
                  }`}>
                    {aesResult}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* RSA Tab */}
          {activeTab === 'rsa' && (
            <div className={`space-y-6 ${encryptionAnimation ? 'animate-pulse' : ''}`}>
              {/* Mode Selection */}
              <div className="flex gap-2 p-2 bg-white bg-opacity-5 rounded-xl">
                <button
                  onClick={() => setRsaMode('encrypt')}
                  className={`flex-1 py-3 px-4 text-sm font-semibold rounded-lg transition-all duration-300 ${
                    rsaMode === 'encrypt'
                      ? 'bg-gradient-to-r from-green-500 to-emerald-500 text-white shadow-lg'
                      : 'text-gray-300 hover:text-white hover:bg-white hover:bg-opacity-10'
                  }`}
                >
                  <Lock className="inline w-4 h-4 mr-2" />
                  Encrypt
                </button>
                <button
                  onClick={() => setRsaMode('decrypt')}
                  className={`flex-1 py-3 px-4 text-sm font-semibold rounded-lg transition-all duration-300 ${
                    rsaMode === 'decrypt'
                      ? 'bg-gradient-to-r from-blue-500 to-cyan-500 text-white shadow-lg'
                      : 'text-gray-300 hover:text-white hover:bg-white hover:bg-opacity-10'
                  }`}
                >
                  <Unlock className="inline w-4 h-4 mr-2" />
                  Decrypt
                </button>
              </div>

              {/* Generate Keys Button */}
              <button
                onClick={generateRSAKeys}
                className="w-full py-3 px-4 bg-gradient-to-r from-purple-500 to-indigo-500 hover:from-purple-600 hover:to-indigo-600 text-white font-semibold rounded-xl transition-all duration-300 transform hover:scale-105 flex items-center justify-center gap-2 shadow-lg"
              >
                <RefreshCw className="w-4 h-4" />
                Generate RSA Key Pair
              </button>

              {/* Public Key */}
              <div>
                <label className="block text-sm font-semibold text-gray-200 mb-3">
                  🔑 Public Key
                </label>
                <textarea
                  value={rsaPublicKey}
                  onChange={(e) => setRsaPublicKey(e.target.value)}
                  placeholder="Public key appears here..."
                  className="w-full px-4 py-3 bg-white bg-opacity-5 backdrop-filter backdrop-blur-lg border border-white border-opacity-10 rounded-xl text-white placeholder-gray-400 resize-none h-20 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-purple-500 focus:border-transparent transition-all"
                />
              </div>

              {/* Private Key */}
              <div>
                <label className="block text-sm font-semibold text-gray-200 mb-3">
                  🔑 Private Key
                </label>
                <textarea
                  value={rsaPrivateKey}
                  onChange={(e) => setRsaPrivateKey(e.target.value)}
                  placeholder="Private key appears here..."
                  className="w-full px-4 py-3 bg-white bg-opacity-5 backdrop-filter backdrop-blur-lg border border-white border-opacity-10 rounded-xl text-white placeholder-gray-400 resize-none h-20 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-purple-500 focus:border-transparent transition-all"
                />
              </div>

              {/* Input Field */}
              <div>
                <label className="block text-sm font-semibold text-gray-200 mb-3">
                  {rsaMode === 'encrypt' ? '📝 Message to Encrypt' : '🔓 Ciphertext to Decrypt'}
                </label>
                <textarea
                  value={rsaInput}
                  onChange={(e) => setRsaInput(e.target.value)}
                  placeholder={rsaMode === 'encrypt' ? 'Enter your secret message...' : 'Enter encrypted ciphertext...'}
                  className="w-full px-4 py-3 bg-white bg-opacity-5 backdrop-filter backdrop-blur-lg border border-white border-opacity-10 rounded-xl text-white placeholder-gray-400 resize-none h-24 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-purple-500 focus:border-transparent transition-all"
                />
              </div>

              {/* Action Button */}
              <button
                onClick={handleRsaAction}
                disabled={isLoading}
                className="w-full py-4 bg-gradient-to-r from-purple-500 to-pink-500 hover:from-purple-600 hover:to-pink-600 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold text-base rounded-xl transition-all duration-300 transform hover:scale-105 flex items-center justify-center gap-3 shadow-lg"
              >
                {isLoading ? (
                  <>
                    <RefreshCw className="w-5 h-5 animate-spin" />
                    <span>Processing...</span>
                  </>
                ) : rsaMode === 'encrypt' ? (
                  <>
                    <Lock className="w-5 h-5" />
                    <span>Encrypt Message</span>
                  </>
                ) : (
                  <>
                    <Unlock className="w-5 h-5" />
                    <span>Decrypt Message</span>
                  </>
                )}
              </button>

              {/* Result */}
              {rsaResult && (
                <div className="pt-2">
                  <div className="flex justify-between items-center mb-3">
                    <label className="block text-sm font-semibold text-gray-200">
                      {rsaResult.startsWith('Error:') ? '❌ Error' : '✅ Result'}
                    </label>
                    <button
                      onClick={() => copyToClipboard(rsaResult, 'rsa')}
                      className="text-xs text-purple-400 hover:text-purple-300 flex items-center gap-2 font-medium transition-colors"
                    >
                      {copied === 'rsa' ? (
                        <>
                          <Check className="w-4 h-4" /> Copied!
                        </>
                      ) : (
                        <>
                          <Copy className="w-4 h-4" /> Copy
                        </>
                      )}
                    </button>
                  </div>
                  <div className={`p-4 rounded-xl text-sm font-mono break-all ${
                    rsaResult.startsWith('Error:') 
                      ? 'bg-red-500 bg-opacity-20 border border-red-500 border-opacity-30 text-red-300' 
                      : 'bg-green-500 bg-opacity-20 border border-green-500 border-opacity-30 text-green-300'
                  }`}>
                    {rsaResult}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default CryptoDemo;
