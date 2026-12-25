import { UserMenu } from "..";

export default function Gallery() {
  return (
    <>
      <UserMenu person="Olga Operator" roleName="Operator" licencesHref="#licences" onSignOut={() => undefined} />
    </>
  );
}
