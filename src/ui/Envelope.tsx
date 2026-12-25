import { verdictText, type AuthCheck, type Report } from '../engine';
import { authTone, authWord, formatDate, toneIcon, verdictTone } from './lib';

function Postmark({ name, check, turn }: { name: string; check: AuthCheck; turn: number }) {
  const tone = authTone(check.result);
  const Icon = toneIcon[tone];
  return (
    <li className={`postmark tone-${tone}`} style={{ rotate: `${turn}deg` }}>
      <span className="postmark-name">{name}</span>
      <Icon size={22} aria-hidden />
      <span className="postmark-word">{authWord[check.result]}</span>
    </li>
  );
}

/** The email drawn as the thing it claims to be: a letter, with its postmarks and the inspector's stamp. */
export function Envelope({ report }: { report: Report }) {
  const { from, to, authentication: a } = report;
  const first = to[0];
  return (
    <section className={`envelope tone-${verdictTone[report.verdict]}`} aria-label="The email">
      <div className="envelope-paper">
        <div className="envelope-from">
          <span className="field-name">From</span>
          <strong>{from?.name || 'No name given'}</strong>
          <span className="address">{from?.address || 'No address'}</span>
        </div>
        <ul className="postmarks" aria-label="Sender checks">
          <Postmark name="SPF" check={a.spf} turn={-5} />
          <Postmark name="DKIM" check={a.dkim} turn={3} />
          <Postmark name="DMARC" check={a.dmarc} turn={-2} />
        </ul>
        <div className="envelope-to">
          <span className="field-name">To</span>
          <span className="address">{first ? first.address || first.name : 'Not shown'}{to.length > 1 ? ` and ${to.length - 1} more` : ''}</span>
          <strong className="envelope-subject">{report.subject || 'No subject'}</strong>
          <span className="envelope-date">{formatDate(report.date)}</span>
        </div>
        <p className="stamp">{verdictText[report.verdict].label}</p>
      </div>
    </section>
  );
}
