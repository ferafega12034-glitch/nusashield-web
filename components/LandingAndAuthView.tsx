'use client';

import React, { useState } from 'react';
import {
  Shield,
  Lock,
  Building2,
  Store,
  CheckCircle2,
  AlertCircle,
  Eye,
  EyeOff,
  Loader2,
  UserPlus,
  LogIn,
} from 'lucide-react';
import {
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
  signOut,
  updateProfile,
} from 'firebase/auth';
import { doc, getDoc, serverTimestamp, setDoc } from 'firebase/firestore';
import { auth, db, handleFirestoreError, OperationType } from '@/lib/firebase';
import { AuditProfileMode, UserSession } from '@/lib/types';

interface LandingAndAuthViewProps {
  selectedProfile: AuditProfileMode;
  onSelectProfile: (mode: AuditProfileMode) => void;
  onAuthenticated: (session: UserSession) => void;
}

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export default function LandingAndAuthView({
  selectedProfile,
  onSelectProfile,
  onAuthenticated,
}: LandingAndAuthViewProps) {
  const [authTab, setAuthTab] = useState<'login' | 'register'>('login');
  const [name, setName] = useState('');
  const [organization, setOrganization] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [suggestRegister, setSuggestRegister] = useState(false);
  const [suggestLogin, setSuggestLogin] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [boundaryError, setBoundaryError] = useState<Error | null>(null);

  if (boundaryError) {
    throw boundaryError;
  }

  const handleProfileChange = (mode: AuditProfileMode) => {
    onSelectProfile(mode);
  };

  const switchAuthTab = (tab: 'login' | 'register') => {
    setAuthTab(tab);
    setErrorMsg('');
    setSuggestRegister(false);
    setSuggestLogin(false);
    setPassword('');
  };

  const handleSubmitForm = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg('');
    setSuggestRegister(false);
    setSuggestLogin(false);

    const trimmedEmail = email.trim();
    const normalizedEmail = trimmedEmail.toLowerCase();
    const trimmedName = name.trim();
    const trimmedOrg = organization.trim();

    if (authTab === 'login') {
      const missing: string[] = [];
      if (!trimmedEmail) missing.push('Email Dinas / Korporat');
      if (!password) missing.push('Kata Sandi');

      if (missing.length > 0) {
        setErrorMsg(
          `Data login belum lengkap. Mohon lengkapi kolom: ${missing.join(' dan ')}.`
        );
        return;
      }

      if (
        normalizedEmail.length < 5 ||
        normalizedEmail.length > 160 ||
        !EMAIL_REGEX.test(normalizedEmail)
      ) {
        setErrorMsg(
          'Format alamat email tidak valid. Pastikan Anda memasukkan email yang benar (contoh: nama@instansi.go.id).'
        );
        return;
      }

      setIsSubmitting(true);
      try {
        const cred = await signInWithEmailAndPassword(auth, normalizedEmail, password);
        const userPath = `users/${cred.user.uid}`;

        let profileSnap;
        try {
          profileSnap = await getDoc(doc(db, 'users', cred.user.uid));
        } catch (fsErr) {
          try {
            handleFirestoreError(fsErr, OperationType.GET, userPath);
          } catch (wrappedErr) {
            setBoundaryError(
              wrappedErr instanceof Error ? wrappedErr : new Error(String(wrappedErr))
            );
            return;
          }
        }

        if (!profileSnap || !profileSnap.exists()) {
          await signOut(auth);
          setErrorMsg(
            'Data profil akun tidak ditemukan di database. Silakan lakukan registrasi auditor baru terlebih dahulu.'
          );
          setSuggestRegister(true);
          return;
        }

        const data = profileSnap.data();
        const session: UserSession = {
          id: cred.user.uid,
          name:
            typeof data.name === 'string' && data.name.trim()
              ? data.name
              : cred.user.displayName || normalizedEmail,
          email:
            typeof data.email === 'string' && data.email.trim()
              ? data.email
              : cred.user.email || normalizedEmail,
          organization:
            typeof data.organization === 'string' && data.organization.trim()
              ? data.organization
              : 'Instansi Terdaftar',
          role:
            typeof data.role === 'string' && data.role.trim()
              ? data.role
              : 'Application Security Auditor',
          profileMode:
            data.profileMode === 'egov' || data.profileMode === 'umkm'
              ? data.profileMode
              : selectedProfile,
        };

        onAuthenticated(session);
      } catch (err: unknown) {
        const code =
          typeof err === 'object' && err !== null && 'code' in err
            ? String((err as { code: unknown }).code)
            : '';

        if (code === 'auth/user-not-found') {
          setErrorMsg(
            'Akun dengan email ini belum terdaftar di database. Silakan registrasi terlebih dahulu sebelum masuk.'
          );
          setSuggestRegister(true);
        } else if (
          code === 'auth/invalid-credential' ||
          code === 'auth/wrong-password'
        ) {
          setErrorMsg(
            'Kredensial tidak cocok dengan data di database atau akun belum terdaftar. Periksa kembali email dan kata sandi Anda, atau daftar akun baru jika belum pernah registrasi.'
          );
          setSuggestRegister(true);
        } else if (code === 'auth/invalid-email') {
          setErrorMsg('Format alamat email tidak valid.');
        } else if (code === 'auth/too-many-requests') {
          setErrorMsg(
            'Terlalu banyak percobaan login yang gagal. Harap tunggu beberapa saat sebelum mencoba lagi.'
          );
        } else if (code === 'auth/operation-not-allowed') {
          setErrorMsg(
            'Metode login Email/Password belum diaktifkan pada Firebase Console project ini. Aktifkan provider Email/Password di Firebase Console terlebih dahulu.'
          );
        } else if (code === 'auth/network-request-failed') {
          setErrorMsg(
            'Gagal terhubung ke server autentikasi. Periksa koneksi internet Anda lalu coba lagi.'
          );
        } else {
          setErrorMsg(
            'Gagal masuk ke akun. Pastikan kredensial Anda sesuai dengan data registrasi di database.'
          );
        }
      } finally {
        setIsSubmitting(false);
      }
      return;
    }

    // Registration flow
    const missingReg: string[] = [];
    if (!trimmedName) missingReg.push('Nama Lengkap Auditor');
    if (!trimmedOrg) missingReg.push('Instansi Pemerintah / Unit Usaha UMKM');
    if (!trimmedEmail) missingReg.push('Email Dinas / Korporat');
    if (!password) missingReg.push('Kata Sandi');

    if (missingReg.length > 0) {
      setErrorMsg(
        `Data registrasi belum lengkap. Mohon isi kolom: ${missingReg.join(', ')}.`
      );
      return;
    }

    if (trimmedName.length < 2 || trimmedName.length > 120) {
      setErrorMsg('Nama lengkap auditor harus terdiri dari 2 hingga 120 karakter.');
      return;
    }

    if (trimmedOrg.length < 2 || trimmedOrg.length > 160) {
      setErrorMsg(
        'Nama instansi pemerintah atau unit usaha UMKM harus terdiri dari 2 hingga 160 karakter.'
      );
      return;
    }

    if (
      normalizedEmail.length < 5 ||
      normalizedEmail.length > 160 ||
      !EMAIL_REGEX.test(normalizedEmail)
    ) {
      setErrorMsg(
        'Format alamat email tidak valid. Pastikan Anda memasukkan email yang benar (contoh: nama@instansi.go.id).'
      );
      return;
    }

    if (password.length < 6) {
      setErrorMsg('Kata sandi minimal harus 6 karakter agar akun Anda terlindungi.');
      return;
    }

    setIsSubmitting(true);
    try {
      const cred = await createUserWithEmailAndPassword(auth, normalizedEmail, password);
      await updateProfile(cred.user, { displayName: trimmedName });

      const canonicalEmail = (cred.user.email || normalizedEmail).toLowerCase();
      const userPath = `users/${cred.user.uid}`;

      try {
        await setDoc(doc(db, 'users', cred.user.uid), {
          uid: cred.user.uid,
          name: trimmedName,
          email: canonicalEmail,
          organization: trimmedOrg,
          role: 'Application Security Auditor',
          profileMode: selectedProfile,
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      } catch (fsErr) {
        try {
          handleFirestoreError(fsErr, OperationType.CREATE, userPath);
        } catch (wrappedErr) {
          setBoundaryError(
            wrappedErr instanceof Error ? wrappedErr : new Error(String(wrappedErr))
          );
          return;
        }
      }

      const session: UserSession = {
        id: cred.user.uid,
        name: trimmedName,
        email: canonicalEmail,
        organization: trimmedOrg,
        role: 'Application Security Auditor',
        profileMode: selectedProfile,
      };

      onAuthenticated(session);
    } catch (err: unknown) {
      const code =
        typeof err === 'object' && err !== null && 'code' in err
          ? String((err as { code: unknown }).code)
          : '';

      if (code === 'auth/email-already-in-use') {
        let existingCred = null;
        try {
          existingCred = await signInWithEmailAndPassword(
            auth,
            normalizedEmail,
            password
          );
        } catch {
          existingCred = null;
        }

        if (existingCred) {
          const existingPath = `users/${existingCred.user.uid}`;
          let existingSnap;
          try {
            existingSnap = await getDoc(doc(db, 'users', existingCred.user.uid));
          } catch (fsErr) {
            try {
              handleFirestoreError(fsErr, OperationType.GET, existingPath);
            } catch (wrappedErr) {
              setBoundaryError(
                wrappedErr instanceof Error ? wrappedErr : new Error(String(wrappedErr))
              );
              return;
            }
          }

          if (existingSnap && !existingSnap.exists()) {
            await updateProfile(existingCred.user, { displayName: trimmedName });
            const canonicalEmail = (
              existingCred.user.email || normalizedEmail
            ).toLowerCase();

            try {
              await setDoc(doc(db, 'users', existingCred.user.uid), {
                uid: existingCred.user.uid,
                name: trimmedName,
                email: canonicalEmail,
                organization: trimmedOrg,
                role: 'Application Security Auditor',
                profileMode: selectedProfile,
                createdAt: serverTimestamp(),
                updatedAt: serverTimestamp(),
              });
            } catch (fsErr) {
              try {
                handleFirestoreError(fsErr, OperationType.CREATE, existingPath);
              } catch (wrappedErr) {
                setBoundaryError(
                  wrappedErr instanceof Error ? wrappedErr : new Error(String(wrappedErr))
                );
                return;
              }
            }

            onAuthenticated({
              id: existingCred.user.uid,
              name: trimmedName,
              email: canonicalEmail,
              organization: trimmedOrg,
              role: 'Application Security Auditor',
              profileMode: selectedProfile,
            });
            return;
          }

          await signOut(auth);
        }

        setErrorMsg(
          'Email ini sudah terdaftar di database. Silakan masuk menggunakan tab Masuk Akun (Login).'
        );
        setSuggestLogin(true);
      } else if (code === 'auth/weak-password') {
        setErrorMsg(
          'Kata sandi terlalu lemah. Gunakan minimal 6 karakter dengan kombinasi huruf dan angka.'
        );
      } else if (code === 'auth/invalid-email') {
        setErrorMsg('Format alamat email tidak valid.');
      } else if (code === 'auth/operation-not-allowed') {
        setErrorMsg(
          'Metode registrasi Email/Password belum diaktifkan pada Firebase Console project ini. Aktifkan provider Email/Password di Firebase Console terlebih dahulu.'
        );
      } else if (code === 'auth/network-request-failed') {
        setErrorMsg(
          'Gagal terhubung ke server database. Periksa koneksi internet Anda lalu coba lagi.'
        );
      } else {
        setErrorMsg(
          'Registrasi gagal diproses. Mohon periksa kembali seluruh data yang Anda masukkan.'
        );
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#060D1A] text-slate-100 flex flex-col">
      {/* Top Bar Contract: 3 zones (Brand, 4 Nav Links, 1 Primary Action) */}
      <header className="flex items-center justify-between gap-8 px-6 lg:px-12 py-4 border-b border-slate-800/80 bg-[#060D1A]/90 backdrop-blur-md sticky top-0 z-30">
        <a
          href="#top"
          className="text-lg font-bold tracking-tight text-white whitespace-nowrap shrink-0 flex items-center gap-2.5"
        >
          <Shield className="w-5 h-5 text-[#00F0FF]" />
          <span>NusaShield AI-SAST</span>
        </a>

        <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-300">
          <a
            href="#arsitektur"
            className="hover:text-[#00F0FF] transition-colors whitespace-nowrap shrink-0"
          >
            Arsitektur Hybrid
          </a>
          <a
            href="#subtema"
            className="hover:text-[#00F0FF] transition-colors whitespace-nowrap shrink-0"
          >
            Konteks SDG 16 &amp; SDG 8
          </a>
          <a
            href="#privasi"
            className="hover:text-[#00F0FF] transition-colors whitespace-nowrap shrink-0"
          >
            Sandbox In-Memory
          </a>
          <a
            href="#portal-akses"
            className="hover:text-[#00F0FF] transition-colors whitespace-nowrap shrink-0"
          >
            Portal Auditor
          </a>
        </nav>

        <div className="flex items-center shrink-0">
          <a
            href="#portal-akses"
            onClick={() => switchAuthTab('login')}
            className="px-4 py-2 text-xs font-semibold text-[#060D1A] bg-[#00F0FF] rounded-lg hover:bg-[#00F0FF]/90 transition-colors whitespace-nowrap shrink-0"
          >
            Masuk / Daftar Akun
          </a>
        </div>
      </header>

      {/* Main Split Hero + Auth Section */}
      <main id="top" className="flex-1 max-w-[1380px] w-full mx-auto px-6 lg:px-12 py-12 lg:py-16">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-stretch">
          {/* Left Column: Hero Narrative & Mode Selector */}
          <div className="lg:col-span-7 flex flex-col justify-between space-y-8">
            <div className="space-y-5">
              <div className="text-xs font-mono text-[#00F0FF] tracking-wide">
                HYBRID STATIC APPLICATION SECURITY TESTING · OWASP TOP 10 · OSV.DEV · GEMINI TRIAGE
              </div>

              <h1
                className="text-3xl sm:text-4xl lg:text-[44px] font-bold tracking-tight text-white leading-[1.15]"
                style={{ textWrap: 'balance' }}
              >
                Audit Keamanan Kode Sumber Layanan Publik &amp; Ekosistem UMKM Digital
              </h1>

              <p className="text-base text-slate-300 leading-relaxed max-w-2xl">
                NusaShield AI-SAST memadukan ketepatan deteksi statis berbasis aturan (setara
                Semgrep, Gitleaks, dan database CVE OSV.dev) dengan kecerdasan Single-Batch AI
                Triage dan pelacakan alur data lintas file (Taint Analysis) langsung di memori
                browser Anda.
              </p>
            </div>

            {/* Mode Profil Audit Selector */}
            <div id="subtema" className="space-y-3 pt-2">
              <div className="flex items-center justify-between">
                <label className="text-xs font-semibold text-slate-300">
                  Pilih Mode Profil Audit (Menyesuaikan Bahasa Laporan Eksekutif):
                </label>
                <span className="text-xs text-slate-400 font-mono">
                  Aktif: {selectedProfile === 'egov' ? 'SPBE / SDG 16' : 'UMKM / SDG 8'}
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <button
                  type="button"
                  onClick={() => handleProfileChange('egov')}
                  className={`text-left p-5 rounded-xl border transition-all cursor-pointer ${
                    selectedProfile === 'egov'
                      ? 'bg-[#0B162C] border-[#00F0FF] shadow-[0_0_25px_rgba(0,240,255,0.12)]'
                      : 'bg-[#091224]/70 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between mb-2">
                    <div className="flex items-center gap-2.5">
                      <Building2
                        className={`w-5 h-5 ${
                          selectedProfile === 'egov' ? 'text-[#00F0FF]' : 'text-slate-400'
                        }`}
                      />
                      <span className="font-semibold text-sm text-white">
                        Layanan Publik / e-Gov
                      </span>
                    </div>
                    <span className="text-xs font-mono text-[#00F0FF]">SDG 16</span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    Smart Governance &amp; SPBE. Fokus pada perlindungan data kependudukan (NIK),
                    kepatuhan standar BSSN &amp; UU PDP, serta pencegahan peretasan portal instansi.
                  </p>
                </button>

                <button
                  type="button"
                  onClick={() => handleProfileChange('umkm')}
                  className={`text-left p-5 rounded-xl border transition-all cursor-pointer ${
                    selectedProfile === 'umkm'
                      ? 'bg-[#0B162C] border-[#10B981] shadow-[0_0_25px_rgba(16,185,129,0.12)]'
                      : 'bg-[#091224]/70 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between mb-2">
                    <div className="flex items-center gap-2.5">
                      <Store
                        className={`w-5 h-5 ${
                          selectedProfile === 'umkm' ? 'text-[#10B981]' : 'text-slate-400'
                        }`}
                      />
                      <span className="font-semibold text-sm text-white">
                        UMKM / Startup Digital
                      </span>
                    </div>
                    <span className="text-xs font-mono text-[#10B981]">SDG 8</span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    Digital Empowerment. Fokus pada pengamanan transaksi pembayaran, perlindungan
                    saldo/pencairan mitra usaha, dan ketahanan rantai pasok aplikasi.
                  </p>
                </button>
              </div>
            </div>

            {/* 4-Engine Architecture Highlights */}
            <div
              id="arsitektur"
              className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-4 border-t border-slate-800/80"
            >
              <div className="space-y-1">
                <div className="text-xs font-mono text-[#00F0FF]">01 · Pattern SAST</div>
                <div className="text-sm font-semibold text-white">Semgrep Ruleset</div>
                <p className="text-xs text-slate-400">
                  Deteksi SQLi, XSS, IDOR, SSRF, RCE, &amp; Path Traversal.
                </p>
              </div>
              <div className="space-y-1">
                <div className="text-xs font-mono text-[#00F0FF]">02 · Secret Scan</div>
                <div className="text-sm font-semibold text-white">Gitleaks Ruleset</div>
                <p className="text-xs text-slate-400">
                  Lacak AWS Key, URI Database, &amp; Token API bocor.
                </p>
              </div>
              <div className="space-y-1">
                <div className="text-xs font-mono text-[#00F0FF]">03 · SCA Engine</div>
                <div className="text-sm font-semibold text-white">Integrasi OSV.dev</div>
                <p className="text-xs text-slate-400">
                  Audit CVE real-time pada package.json &amp; requirements.txt.
                </p>
              </div>
              <div className="space-y-1">
                <div className="text-xs font-mono text-[#10B981]">04 · AI Triage</div>
                <div className="text-sm font-semibold text-white">Single-Batch &amp; VFS</div>
                <p className="text-xs text-slate-400">
                  Eliminasi False Positive &amp; buat kode patch otomatis.
                </p>
              </div>
            </div>
          </div>

          {/* Right Column: Authenticated Portal (Login / Register stored in Firebase) */}
          <div
            id="portal-akses"
            className="lg:col-span-5 bg-[#0B1528] border border-slate-800 rounded-2xl p-6 sm:p-8 flex flex-col justify-between"
          >
            <div className="space-y-6">
              <div className="flex items-center justify-between border-b border-slate-800 pb-4">
                <div>
                  <h2 className="text-lg font-bold text-white">Portal Akses Auditor</h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Masuk dengan akun terdaftar atau daftarkan akun auditor baru ke database
                  </p>
                </div>
                <Lock className="w-5 h-5 text-[#00F0FF]" />
              </div>

              {/* Segmented Login / Register Switch */}
              <div className="flex items-center gap-1 p-1 bg-[#060D1A] rounded-lg border border-slate-800">
                <button
                  type="button"
                  onClick={() => switchAuthTab('login')}
                  className={`flex-1 py-2 text-xs font-semibold rounded-md transition-colors cursor-pointer flex items-center justify-center gap-1.5 ${
                    authTab === 'login'
                      ? 'bg-[#112240] text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <LogIn className="w-3.5 h-3.5" />
                  <span>Masuk Akun (Login)</span>
                </button>
                <button
                  type="button"
                  onClick={() => switchAuthTab('register')}
                  className={`flex-1 py-2 text-xs font-semibold rounded-md transition-colors cursor-pointer flex items-center justify-center gap-1.5 ${
                    authTab === 'register'
                      ? 'bg-[#112240] text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <UserPlus className="w-3.5 h-3.5" />
                  <span>Registrasi Auditor Baru</span>
                </button>
              </div>

              <form onSubmit={handleSubmitForm} noValidate className="space-y-4">
                {authTab === 'register' && (
                  <>
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1.5">
                        Nama Lengkap Auditor <span className="text-rose-400">*</span>
                      </label>
                      <input
                        type="text"
                        value={name}
                        onChange={(e) => {
                          setName(e.target.value);
                          if (errorMsg) setErrorMsg('');
                        }}
                        placeholder="Masukkan nama lengkap Anda"
                        autoComplete="name"
                        disabled={isSubmitting}
                        className="w-full px-3.5 py-2.5 text-sm bg-[#060D1A] border border-slate-700 rounded-lg text-white placeholder:text-slate-500 focus:outline-none focus:border-[#00F0FF] disabled:opacity-60"
                      />
                    </div>

                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1.5">
                        Instansi Pemerintah / Unit Usaha UMKM{' '}
                        <span className="text-rose-400">*</span>
                      </label>
                      <input
                        type="text"
                        value={organization}
                        onChange={(e) => {
                          setOrganization(e.target.value);
                          if (errorMsg) setErrorMsg('');
                        }}
                        placeholder="Masukkan nama instansi atau unit usaha"
                        autoComplete="organization"
                        disabled={isSubmitting}
                        className="w-full px-3.5 py-2.5 text-sm bg-[#060D1A] border border-slate-700 rounded-lg text-white placeholder:text-slate-500 focus:outline-none focus:border-[#00F0FF] disabled:opacity-60"
                      />
                    </div>
                  </>
                )}

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Email Dinas / Korporat <span className="text-rose-400">*</span>
                  </label>
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => {
                      setEmail(e.target.value);
                      if (errorMsg) setErrorMsg('');
                    }}
                    placeholder="Masukkan alamat email Anda"
                    autoComplete={authTab === 'login' ? 'username' : 'email'}
                    disabled={isSubmitting}
                    className="w-full px-3.5 py-2.5 text-sm bg-[#060D1A] border border-slate-700 rounded-lg text-white placeholder:text-slate-500 focus:outline-none focus:border-[#00F0FF] disabled:opacity-60"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Kata Sandi <span className="text-rose-400">*</span>
                  </label>
                  <div className="relative">
                    <input
                      type={showPassword ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => {
                        setPassword(e.target.value);
                        if (errorMsg) setErrorMsg('');
                      }}
                      placeholder={
                        authTab === 'register'
                          ? 'Buat kata sandi (minimal 6 karakter)'
                          : 'Masukkan kata sandi Anda'
                      }
                      autoComplete={authTab === 'login' ? 'current-password' : 'new-password'}
                      disabled={isSubmitting}
                      className="w-full pl-3.5 pr-10 py-2.5 text-sm bg-[#060D1A] border border-slate-700 rounded-lg text-white placeholder:text-slate-500 focus:outline-none focus:border-[#00F0FF] disabled:opacity-60"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={
                        showPassword ? 'Sembunyikan kata sandi' : 'Tampilkan kata sandi'
                      }
                      className="absolute inset-y-0 right-0 px-3 flex items-center text-slate-400 hover:text-slate-200 cursor-pointer"
                    >
                      {showPassword ? (
                        <EyeOff className="w-4 h-4" />
                      ) : (
                        <Eye className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                </div>

                {errorMsg && (
                  <div
                    role="alert"
                    className="text-xs text-rose-300 bg-rose-950/60 border border-rose-800 rounded-lg px-3.5 py-2.5 space-y-2"
                  >
                    <div className="flex items-start gap-2">
                      <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                      <span className="leading-relaxed">{errorMsg}</span>
                    </div>
                    {suggestRegister && authTab === 'login' && (
                      <button
                        type="button"
                        onClick={() => switchAuthTab('register')}
                        className="text-[#00F0FF] hover:underline font-semibold cursor-pointer block ml-6"
                      >
                        Belum punya akun? Klik untuk Registrasi Auditor Baru &rarr;
                      </button>
                    )}
                    {suggestLogin && authTab === 'register' && (
                      <button
                        type="button"
                        onClick={() => switchAuthTab('login')}
                        className="text-[#00F0FF] hover:underline font-semibold cursor-pointer block ml-6"
                      >
                        Sudah punya akun? Klik untuk Masuk Akun (Login) &rarr;
                      </button>
                    )}
                  </div>
                )}

                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="w-full py-2.5 px-4 bg-[#10B981] hover:bg-[#10B981]/90 disabled:opacity-60 disabled:cursor-not-allowed text-[#060D1A] font-bold text-xs rounded-lg transition-colors cursor-pointer flex items-center justify-center gap-2"
                >
                  {isSubmitting ? (
                    <>
                      <Loader2 className="w-4 h-4 animate-spin" />
                      <span>
                        {authTab === 'login'
                          ? 'Memverifikasi Kredensial...'
                          : 'Menyimpan Data Registrasi...'}
                      </span>
                    </>
                  ) : (
                    <span>
                      {authTab === 'login'
                        ? 'Masuk ke Ruang Kerja Audit'
                        : 'Daftarkan Akun & Masuk Workspace'}
                    </span>
                  )}
                </button>
              </form>

              <p className="text-[11px] text-slate-400 leading-relaxed">
                {authTab === 'login'
                  ? 'Kredensial Anda akan dicocokkan langsung dengan basis data akun terdaftar. Jika belum memiliki akun, silakan pilih tab Registrasi Auditor Baru.'
                  : 'Data akun Anda akan disimpan secara aman di basis data sehingga dapat digunakan kembali untuk masuk setelah keluar sesi.'}
              </p>
            </div>

            {/* Privacy Assurance Note */}
            <div
              id="privasi"
              className="mt-6 pt-4 border-t border-slate-800/80 flex items-start gap-2.5 text-xs text-slate-400"
            >
              <CheckCircle2 className="w-4 h-4 text-[#10B981] shrink-0 mt-0.5" />
              <span>
                Privasi Terjamin: Ekstraksi ZIP dilakukan 100% di memori browser (In-Memory
                Sandbox) dan kode sumber tidak disimpan permanen di server eksternal.
              </span>
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
