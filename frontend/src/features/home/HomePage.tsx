import type { FocusEvent } from 'react';
import { ButtonLink } from '../../shared/ui/Button';
import { Icon } from '../../shared/ui/Icon';
import type { IconName } from '../../shared/ui/Icon';
import { HeroGraph } from './HeroGraph';
import { Panel } from './Panel';
import { PublicPreview } from './PublicPreview';
import { riseOrder } from './riseOrder';
import { useReveal } from './useReveal';
import { useTopbarHeight } from './useTopbarHeight';
import './home.css';

type About = {
  id: string;
  icon: IconName;
  title: string;
  body: string;
};

// Keep this honest: only what the service really provides, and never a promise
// that a scanned workflow is safe.
const ABOUT: About[] = [
  {
    id: 'find',
    icon: 'file',
    title: '모아서 보기',
    body: '여러 사람이 공개한 n8n 워크플로를 한곳에서 둘러봅니다. 로그인하지 않아도 볼 수 있습니다.',
  },
  {
    id: 'use',
    icon: 'download',
    title: '받아서 쓰기',
    body: '필요한 버전의 JSON을 내려받아 n8n에 가져옵니다. 내려받을 때는 로그인이 필요합니다.',
  },
  {
    id: 'share',
    icon: 'layers',
    title: '올려서 나누기',
    body: '내 워크플로를 버전별로 보관하고, 원하는 버전만 골라 공개합니다.',
  },
];

const STEPS: { title: string; body: string }[] = [
  {
    title: 'JSON 내보내기',
    body: 'n8n 편집기에서 워크플로를 JSON 파일로 내보냅니다.',
  },
  {
    title: '올려서 v1로 등록',
    body: 'Google 계정으로 로그인한 뒤 파일을 올리면 v1로 저장됩니다.',
  },
  {
    title: '수정하고 새 버전으로',
    body: '고친 파일을 비교한 뒤 새 버전(v2, v3…)으로 등록하면 이전 버전은 그대로 남습니다.',
  },
  {
    title: '원하는 버전 받기',
    body: '버전 목록에서 필요한 버전의 원본을 내려받습니다.',
  },
];

/**
 * A panel may be lying over the stuck hero, and the browser does not scroll to
 * what it already counts as on screen. Bring it back for keyboard focus only:
 * scrolling on a mouse press would move the button away from the click.
 */
function showFocusedHero(event: FocusEvent<HTMLElement>) {
  if (event.target.matches(':focus-visible')) window.scrollTo({ top: 0 });
}

export function HomePage() {
  const home = useTopbarHeight<HTMLDivElement>();
  // The hero stays stuck behind the panels, so a marker at the top of the page
  // is what tells whether it is back in view.
  const [mark, reveal] = useReveal<HTMLDivElement>();

  return (
    <div ref={home} className="home">
      <div ref={mark} className="hero-mark" />
      <section
        className={`hero ${reveal}`}
        aria-labelledby="hero-heading"
        onFocus={showFocusedHero}
      >
        <HeroGraph variant="hero" />
        <div className="hero-copy">
          <h1 id="hero-heading" className="rise">
            Workflow Hub
          </h1>
          <p className="hero-lead rise" style={riseOrder(1)}>
            n8n 워크플로 모음
          </p>
          <div className="hero-actions rise" style={riseOrder(2)}>
            <ButtonLink to="/workflows">
              공개 워크플로 둘러보기
              <Icon name="arrow-right" size={16} />
            </ButtonLink>
            <ButtonLink to="/my/new" variant="secondary">
              워크플로 등록하기
            </ButtonLink>
          </div>
        </div>
      </section>

      <PublicPreview />

      <Panel headingId="about-heading" backdrop="about">
        <h2 id="about-heading" className="section-title rise">
          Workflow Hub는
        </h2>
        <ul className="about">
          {ABOUT.map((item, index) => (
            <li key={item.id} className="rise" style={riseOrder(index + 1)}>
              <Icon name={item.icon} size={28} />
              <h3>{item.title}</h3>
              <p>{item.body}</p>
            </li>
          ))}
        </ul>
        <p className="about-note rise" style={riseOrder(ABOUT.length + 1)}>
          <Icon name="shield" size={18} />
          등록한 버전은 실행하지 않고 파일 내용만 검사해 결과를 보여 줍니다.
          발견된 항목이 없어도 안전하다는 보증은 아닙니다.
        </p>
      </Panel>

      <Panel headingId="steps-heading">
        <div className="split">
          <h2 id="steps-heading" className="section-title rise">
            사용 방법
          </h2>
          <ol className="steps">
            {STEPS.map((step, index) => (
              <li
                key={step.title}
                className="rise"
                style={riseOrder(index + 1)}
              >
                <span className="step-num">{index + 1}</span>
                <h3>{step.title}</h3>
                <p className="muted">{step.body}</p>
              </li>
            ))}
          </ol>
        </div>
      </Panel>

      <Panel headingId="cta-heading" backdrop="cta">
        <div className="cta">
          <h2 id="cta-heading" className="section-title rise">
            첫 워크플로를 등록해 보세요
          </h2>
          <p className="rise" style={riseOrder(1)}>
            n8n 편집기에서 내보낸 JSON 파일 하나면 충분합니다.
          </p>
          <div className="cta-actions rise" style={riseOrder(2)}>
            <ButtonLink to="/my/new">
              워크플로 등록하기
              <Icon name="arrow-right" size={16} />
            </ButtonLink>
            <ButtonLink to="/my" variant="secondary">
              내 워크플로 보기
            </ButtonLink>
          </div>
        </div>
      </Panel>
    </div>
  );
}
