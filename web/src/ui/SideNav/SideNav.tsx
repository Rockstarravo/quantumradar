import { ui } from "../../labels";
import { Icon, type IconName } from "../Icon/Icon";
import styles from "./SideNav.module.css";

export interface NavGroup {
  title: string;
  links: { href: string; label: string; icon: IconName; current: boolean }[];
}

// SideNav lists the console's sections in groups.
export function SideNav({ groups }: { groups: NavGroup[] }) {
  return (
    <nav className={styles.nav} aria-label={ui.sections}>
      {groups.map((g) => (
        <div key={g.title} className={styles.group}>
          <p className={styles.title}>{g.title}</p>
          <ul className={styles.list} aria-label={g.title}>
            {g.links.map((l) => (
              <li key={l.href}>
                <a className={styles.link} href={l.href} aria-current={l.current ? "page" : undefined}>
                  <Icon name={l.icon} />
                  {l.label}
                </a>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </nav>
  );
}
