import { useRef, type ReactNode } from "react";
import { ui } from "../../labels";
import { Button } from "../Button/Button";
import { Icon } from "../Icon/Icon";
import { Page } from "../layout/layout";
import { SideNav, type NavGroup } from "../SideNav/SideNav";
import styles from "./AppShell.module.css";

// AppShell is the frame around every page: the side menu, the bar with the
// user menu, and the page itself.
export function AppShell({ groups, user, children }: { groups: NavGroup[]; user: ReactNode; children: ReactNode }) {
  const main = useRef<HTMLElement>(null);
  return (
    <div className={styles.shell}>
      {/* A button, not a link: the address's fragment holds the route. */}
      <div className={styles.skip}>
        <Button onClick={() => main.current?.focus()}>{ui.skip}</Button>
      </div>
      <div className={styles.side}>
        <div className={styles.product}>
          <Icon name="radar" size={20} />
          {ui.product}
        </div>
        <SideNav groups={groups} />
      </div>
      <div>
        <header className={styles.bar}>{user}</header>
        <main className={styles.main} ref={main} tabIndex={-1}>
          <Page>{children}</Page>
        </main>
      </div>
    </div>
  );
}
