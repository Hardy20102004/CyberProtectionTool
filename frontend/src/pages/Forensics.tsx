import React, { useState, useEffect } from 'react';
import { api } from '@/services/api';
import { ForensicArtifact } from '@/types';
import { useAuth } from '@/context/AuthContext';
import { FileCode, Upload, ShieldAlert, CheckCircle2, Terminal, Hash, Eye } from 'lucide-react';
import { motion } from 'framer-motion';

export const Forensics: React.FC = () => {
  const { hasRole } = useAuth();
  const [artifacts, setArtifacts] = useState<ForensicArtifact[]>([]);
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [selectedArtifact, setSelectedArtifact] = useState<ForensicArtifact | null>(null);

  const fetchArtifacts = async () => {
    try {
      const res = await api.get<ForensicArtifact[]>('/forensics/artifacts');
      setArtifacts(res.data);
    } catch (e) {
      console.error('Error fetching artifacts:', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchArtifacts();
  }, []);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setUploading(true);
    const formData = new FormData();
    formData.append('file', file);
    formData.append('artifact_type', file.name.endsWith('.pcap') ? 'PCAP_CAPTURE' : 'MEMORY_DUMP');

    try {
      const res = await api.post<ForensicArtifact>('/forensics/upload', formData, {
        headers: { 'Content-Type': 'multipart/form-data' }
      });
      setArtifacts((prev) => [res.data, ...prev]);
      alert(`Artifact ${file.name} uploaded! SHA256 & YARA evaluation complete.`);
    } catch (err: any) {
      alert(err.response?.data?.detail || 'Upload failed.');
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-xl font-bold font-mono text-white flex items-center gap-2">
          <FileCode className="w-6 h-6 text-purple-400" />
          <span>DIGITAL FORENSICS WORKBENCH & YARA SCANNER</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Cryptographic chain of custody (SHA256/MD5), automated YARA signature evaluation, and PCAP stream IOC extraction.
        </p>
      </div>

      {/* Upload Dropzone */}
      <div className="glass-panel p-8 border border-dashed border-cyan-500/40 hover:border-cyan-400 transition-colors text-center relative">
        <input
          type="file"
          onChange={handleFileUpload}
          disabled={uploading || !hasRole(['SOC_Lead', 'Analyst'])}
          className="absolute inset-0 opacity-0 cursor-pointer disabled:cursor-not-allowed"
        />
        <Upload className={`w-10 h-10 text-cyan-400 mx-auto mb-3 ${uploading ? 'animate-bounce' : ''}`} />
        <h3 className="font-mono font-bold text-slate-100 text-sm">
          {uploading ? 'Analyzing Evidence Artifact (Hashing & YARA)...' : 'Drop Memory Dump (.dmp) or PCAP Capture (.pcap) here'}
        </h3>
        <p className="text-xs text-slate-500 font-mono mt-1">
          Supported: LSASS memory dumps, ransomware encrypted precursors, CobaltStrike binaries, and network capture dumps.
        </p>
      </div>

      {/* Artifacts Table */}
      <div className="glass-panel p-6 border border-cyber-border">
        <h3 className="text-sm font-semibold font-mono text-slate-200 mb-4">Chain of Custody Artifact Repository</h3>
        
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-cyber-border text-[11px] font-mono uppercase tracking-wider text-slate-400">
                <th className="py-3 px-4">Artifact Name / Type</th>
                <th className="py-3 px-4">SHA256 Cryptographic Hash</th>
                <th className="py-3 px-4">YARA Evaluation Result</th>
                <th className="py-3 px-4">Uploaded At</th>
                <th className="py-3 px-4 text-right">Extracted Strings / IOCs</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-cyber-border/60 text-xs font-mono">
              {artifacts.map((art) => (
                <tr key={art.id} className="hover:bg-cyber-bg/50 transition-colors">
                  <td className="py-4 px-4 font-sans font-semibold text-slate-200">
                    <div className="flex items-center gap-2 font-mono">
                      <span>{art.file_name}</span>
                      <span className="px-2 py-0.5 rounded text-[10px] bg-purple-950 border border-purple-500/40 text-purple-300">
                        {art.artifact_type}
                      </span>
                    </div>
                  </td>
                  <td className="py-4 px-4 font-mono text-[11px] text-slate-400 max-w-xs truncate">
                    <span title={art.file_hash_sha256}>{art.file_hash_sha256}</span>
                  </td>
                  <td className="py-4 px-4">
                    <span className={`px-2.5 py-1 rounded text-[11px] font-bold inline-flex items-center gap-1.5 ${
                      art.yara_match_result.includes('CLEAN') 
                        ? 'bg-emerald-950 text-emerald-300 border border-emerald-500/40' 
                        : 'bg-red-950 text-red-400 border border-red-500/50 animate-pulse'
                    }`}>
                      {art.yara_match_result.includes('CLEAN') ? <CheckCircle2 className="w-3.5 h-3.5" /> : <ShieldAlert className="w-3.5 h-3.5" />}
                      <span>{art.yara_match_result}</span>
                    </span>
                  </td>
                  <td className="py-4 px-4 text-slate-500">
                    {new Date(art.uploaded_at).toLocaleString()}
                  </td>
                  <td className="py-4 px-4 text-right">
                    <button
                      onClick={() => setSelectedArtifact(art)}
                      className="cyber-button text-[11px] py-1.5 px-3 font-mono inline-flex items-center gap-1.5"
                    >
                      <Eye className="w-3.5 h-3.5" />
                      <span>View Strings ({art.extracted_strings?.length || 0})</span>
                    </button>
                  </td>
                </tr>
              ))}
              {artifacts.length === 0 && !loading && (
                <tr>
                  <td colSpan={5} className="py-12 text-center text-slate-500 font-mono">
                    No digital forensics artifacts uploaded yet. Use the upload dropzone above.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Extracted Strings / IOCs Modal */}
      {selectedArtifact && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <motion.div
            initial={{ scale: 0.95, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            className="max-w-3xl w-full glass-panel-glow p-8 border border-purple-500/60 max-h-[85vh] overflow-y-auto space-y-6"
          >
            <div className="flex items-center justify-between border-b border-cyber-border pb-4">
              <div className="flex items-center gap-3">
                <FileCode className="w-6 h-6 text-purple-400" />
                <div>
                  <h3 className="text-base font-bold font-mono text-white">{selectedArtifact.file_name}</h3>
                  <span className="text-xs text-slate-400 font-mono">SHA256: {selectedArtifact.file_hash_sha256}</span>
                </div>
              </div>
              <span className="cyber-badge bg-purple-950 text-purple-300 border-purple-500/40">
                {selectedArtifact.yara_match_result}
              </span>
            </div>

            {selectedArtifact.network_iocs && selectedArtifact.network_iocs.length > 0 && (
              <div className="space-y-2">
                <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-cyan-400">Extracted Network IOCs / PCAP Indicators</h4>
                <div className="p-4 bg-cyber-bg border border-cyber-border rounded-xl space-y-2 font-mono text-xs">
                  {selectedArtifact.network_iocs.map((ioc, idx) => (
                    <div key={idx} className="flex items-center gap-2 text-slate-300">
                      <span className="text-cyan-400 font-bold">[{ioc.protocol}]</span>
                      <span>{ioc.info || `${ioc.source_ip || ''} -> ${ioc.destination_ip || ''}:${ioc.destination_port || ''}`}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="space-y-2">
              <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-emerald-400">Extracted ASCII / UTF-16 Strings</h4>
              <div className="p-4 bg-cyber-bg border border-cyber-border rounded-xl font-mono text-xs text-slate-300 space-y-1 max-h-60 overflow-y-auto">
                {selectedArtifact.extracted_strings?.map((str, idx) => (
                  <div key={idx} className="truncate text-slate-400 hover:text-white">
                    <span className="text-slate-600 mr-2">{idx + 1}.</span> {str}
                  </div>
                ))}
                {(!selectedArtifact.extracted_strings || selectedArtifact.extracted_strings.length === 0) && (
                  <p className="text-slate-500">No ASCII strings extracted from this artifact.</p>
                )}
              </div>
            </div>

            <div className="flex justify-end pt-4 border-t border-cyber-border">
              <button
                type="button"
                onClick={() => setSelectedArtifact(null)}
                className="cyber-button text-xs font-mono py-2 px-6"
              >
                Close Forensics View
              </button>
            </div>
          </motion.div>
        </div>
      )}
    </div>
  );
};
