import type { ReactNode } from "react";
import { cx } from "../cx";
import { Icon, type IconName } from "../Icon/Icon";
import styles from "./Banner.module.css";

export type BannerTone = "info" | "success" | "warning" | "error";

const icons: Record<BannerTone, IconName> = { info: "info", success: "circle-check", warning: "triangle-alert", error: "octagon-x" };

// Banner says something about the whole page or section and what to do
// about it. An error is announced at once.
export function Banner({ tone = "info", children, action }: { tone?: BannerTone; children: ReactNode; action?: ReactNode }) {
  return (
    <div className={cx(styles.banner, tone !== "info" && styles[tone])} role={tone === "error" ? "alert" : "status"}>
      <Icon name={icons[tone]} size={20} />
      <div className={styles.body}>{children}</div>
      {action}
    </div>
  );
}
