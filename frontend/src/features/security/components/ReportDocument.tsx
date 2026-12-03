import {
  SEVERITY_LABEL,
  type ReportDoc,
  type ReportGroup,
} from '../lib/reportDocument';

function Groups({ title, groups }: { title: string; groups: ReportGroup[] }) {
  if (groups.length === 0) return null;
  return (
    <section>
      <h3>{title}</h3>
      {groups.map((item) => (
        <div key={item.key} className="report-group">
          <h4>
            {item.heading}{' '}
            <span className="muted">({item.entries.length}건)</span>
          </h4>
          <p>{item.explanation}</p>
          <p>
            <strong>조치:</strong> {item.action}
          </p>
          <ul>
            {item.entries.map((entry, index) => (
              <li key={`${entry.locations.join('|')}-${index}`}>
                {entry.severity && (
                  <span
                    className={`scan-severity scan-severity-${entry.severity}`}
                  >
                    {SEVERITY_LABEL[entry.severity]}
                  </span>
                )}{' '}
                {entry.title && <strong>{entry.title} </strong>}
                {entry.locations.length > 0 ? (
                  <span className="scan-card-where">
                    위치 {entry.locations.join(', ')}
                  </span>
                ) : (
                  <span className="muted">위치 정보 없음</span>
                )}
                {entry.explanation && <p>{entry.explanation}</p>}
                {entry.details.map((detail) => (
                  <p key={detail} className="muted">
                    근거: {detail}
                  </p>
                ))}
                {entry.action && (
                  <p>
                    <strong>조치:</strong> {entry.action}
                  </p>
                )}
              </li>
            ))}
          </ul>
        </div>
      ))}
    </section>
  );
}

/** The report as a document: what it found, where, and what could not be checked. */
export function ReportDocument({ doc }: { doc: ReportDoc }) {
  return (
    <article className="report-document">
      <dl className="report-meta">
        <div>
          <dt>버전</dt>
          <dd>{doc.versionLabel}</dd>
        </div>
        {doc.scannedAt && (
          <div>
            <dt>검사 시각</dt>
            <dd>{doc.scannedAt}</dd>
          </div>
        )}
        <div>
          <dt>파일 SHA-256</dt>
          <dd className="scan-card-where">{doc.inputSha256}</dd>
        </div>
      </dl>

      <p className="report-verdict">{doc.verdict}</p>
      {doc.notices.map((notice) => (
        <p key={notice} className="scan-error">
          {notice}
        </p>
      ))}
      {doc.omittedNote && <p className="muted">{doc.omittedNote}</p>}

      <section>
        <h3>요약</h3>
        <p>{doc.headline}</p>
        <p className="muted">{doc.explanation}</p>
        <ul>
          <li>위험 후보 {doc.counts.findings}건</li>
          <li>분석하지 못한 곳 {doc.counts.analysisGaps}건</li>
          <li>사용 전 확인할 것 {doc.counts.environmentChecks}건</li>
        </ul>
      </section>

      {doc.capabilities.length > 0 && (
        <section>
          <h3>이 워크플로가 하는 일</h3>
          <ul>
            {doc.capabilities.map((capability) => (
              <li key={capability}>{capability}</li>
            ))}
          </ul>
        </section>
      )}

      <Groups title="위험 후보" groups={doc.findings} />
      <Groups title="분석하지 못한 곳" groups={doc.analysisGaps} />
      <Groups title="사용 전 확인할 것" groups={doc.environmentChecks} />

      {doc.scopeNotes.length > 0 && (
        <section>
          <h3>검사 범위 안내</h3>
          <ul>
            {doc.scopeNotes.map((note) => (
              <li key={note.key}>
                {note.title && <strong>{note.title} </strong>}
                {note.explanation} {note.action}
              </li>
            ))}
          </ul>
        </section>
      )}
    </article>
  );
}
