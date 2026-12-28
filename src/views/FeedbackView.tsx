import { useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { save } from '@tauri-apps/plugin-dialog';
import { motion } from 'framer-motion';
import { MessageSquare, Server, Code, ExternalLink, FileDown } from 'lucide-react';
import { useEngineStore } from '../store/engineStore';
import { translations } from '../utils/translations';
import { Toast } from '../components/Toast/Toast';
import styles from './FeedbackView.module.css';

interface SupportBundleSummary {
  fileName: string;
  logCount: number;
  hasCrashReport: boolean;
}

export function FeedbackView() {
  const language = useEngineStore((s) => s.language);
  const t = translations[language];
  const [toast, setToast] = useState<{ message: string | null; type: 'success' | 'error' }>({
    message: null,
    type: 'error',
  });
  const [isExporting, setIsExporting] = useState(false);

  const openUrl = (url: string) => {
    invoke('open_url', { url }).catch((err) => {
      console.error('Failed to open external URL:', err);
      setToast({
        message: language === 'tr'
          ? `Bağlantı açılamadı: ${err}`
          : `Could not open link: ${err}`,
        type: 'error',
      });
    });
  };

  const handleExportSupportBundle = async () => {
    if (isExporting) return;
    setIsExporting(true);
    try {
      const selectedPath = await save({
        filters: [{ name: 'JSON', extensions: ['json'] }],
        defaultPath: 'vane-support-bundle.json',
      });
      if (!selectedPath) return;
      const finalPath = selectedPath.toLowerCase().endsWith('.json')
        ? selectedPath
        : `${selectedPath}.json`;
      const summary = await invoke<SupportBundleSummary>('export_support_bundle', {
        filePath: finalPath,
      });
      setToast({
        message: `${t.supportBundleSuccess}: ${summary.fileName}`,
        type: 'success',
      });
    } catch (err) {
      setToast({
        message: `${t.supportBundleError}: ${String(err)}`,
        type: 'error',
      });
    } finally {
      setIsExporting(false);
    }
  };

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.98 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.2, ease: 'easeOut' }}
      className={styles.container}
    >
      <header className={styles.header}>
        <h2 className={styles.title}>
          {language === 'tr' ? 'Geri Bildirim & Topluluk' : 'Feedback & Community'}
        </h2>
        <p className={styles.subtitle}>
          {language === 'tr' ? 'Topluluğumuza katılın, hata bildirin veya yeni özellikler talep edin.' : 'Join our community, report bugs, or request new features.'}
        </p>
      </header>

      <div className={styles.grid}>
        {/* Discord Profile */}
        <div className={styles.card}>
          <div className={styles.cardHeader}>
            <div className={`${styles.iconWrapper} ${styles.discordIcon}`}>
              <MessageSquare size={20} />
            </div>
            <div>
              <h3 className={styles.cardTitle}>{language === 'tr' ? 'Geliştirici' : 'Developer'}</h3>
              <p className={styles.cardSubtitle}>@Lulushu</p>
            </div>
          </div>
          <button
            type="button"
            className={`${styles.actionBtn} ${styles.discordBtn}`}
            onClick={() => openUrl('https://discord.com/users/852103749228036136')}
          >
            <ExternalLink size={14} /> {language === 'tr' ? 'Mesaj Gönder' : 'Send a Message'}
          </button>
        </div>

        {/* Discord Server */}
        <div className={styles.card}>
          <div className={styles.cardHeader}>
            <div className={`${styles.iconWrapper} ${styles.serverIcon}`}>
              <Server size={20} />
            </div>
            <div>
              <h3 className={styles.cardTitle}>{language === 'tr' ? 'Discord Topluluğu' : 'Discord Community'}</h3>
              <p className={styles.cardSubtitle}>{language === 'tr' ? 'Vane DPI Resmi Sunucusu' : 'Vane DPI Official Server'}</p>
            </div>
          </div>
          <button
            type="button"
            className={`${styles.actionBtn} ${styles.serverBtn}`}
            onClick={() => openUrl('https://discord.gg/luppux')}
          >
            <ExternalLink size={14} /> {language === 'tr' ? 'Sunucuya Katıl' : 'Join Server'}
          </button>
        </div>

        {/* GitHub Repository */}
        <div className={styles.card}>
          <div className={styles.cardHeader}>
            <div className={`${styles.iconWrapper} ${styles.githubIcon}`}>
              <Code size={20} />
            </div>
            <div>
              <h3 className={styles.cardTitle}>{language === 'tr' ? 'GitHub Deposu' : 'GitHub Repository'}</h3>
              <p className={styles.cardSubtitle}>{language === 'tr' ? 'Projeyi yıldızlayın & hata bildirin' : 'Star the project & report issues'}</p>
            </div>
          </div>
          <button
            type="button"
            className={styles.actionBtn}
            onClick={() => openUrl('https://github.com/lulushuz/Vane')}
          >
            <ExternalLink size={14} /> {language === 'tr' ? 'Depoyu Görüntüle' : 'View Repository'}
          </button>
        </div>

        {/* Diagnostics / Support Bundle */}
        <div className={styles.card}>
          <div className={styles.cardHeader}>
            <div className={`${styles.iconWrapper} ${styles.githubIcon}`}>
              <FileDown size={20} />
            </div>
            <div>
              <h3 className={styles.cardTitle}>{t.supportBundleTitle}</h3>
              <p className={styles.cardSubtitle}>{t.supportBundleSubtitle}</p>
            </div>
          </div>
          <button
            type="button"
            className={styles.actionBtn}
            onClick={() => void handleExportSupportBundle()}
            disabled={isExporting}
          >
            <FileDown size={14} /> {isExporting ? t.exporting : t.exportSupportBundle}
          </button>
        </div>
      </div>

      <Toast
        floating
        message={toast.message}
        type={toast.type}
        onDismiss={() => setToast((prev) => ({ ...prev, message: null }))}
      />
    </motion.div>
  );
}
