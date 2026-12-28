import { ui } from "../../labels";
import { Icon } from "../Icon/Icon";
import { Menu } from "../Menu/Menu";
import styles from "./UserMenu.module.css";

// UserMenu shows who is signed in and in which role, with the licences of
// what the console is made of and the way out.
export function UserMenu({
  person,
  roleName,
  licencesHref,
  onSignOut,
}: {
  person: string;
  roleName: string;
  licencesHref: string;
  onSignOut: () => void;
}) {
  return (
    <Menu
      trigger={
        <>
          <Icon name="circle-user" size={20} />
          <span className={styles.name}>{person}</span> <span className={styles.role}>{roleName}</span>
          <Icon name="chevron-down" />
        </>
      }
      items={[
        { label: ui.licences, icon: "scale", href: licencesHref },
        { label: ui.signOut, icon: "log-out", onSelect: onSignOut },
      ]}
    />
  );
}
