import { iconNames } from "../icons/icons";
import { Icon, Inline } from "..";

export default function Gallery() {
  return (
    <Inline gap="4">
      {iconNames.map((name) => (
        <Inline key={name} gap="1">
          <Icon name={name} />
          <Icon name={name} size={20} />
          <small>{name}</small>
        </Inline>
      ))}
    </Inline>
  );
}
