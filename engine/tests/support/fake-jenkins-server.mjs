/** The fake Jenkins as a process of its own. Prints its address. */
import { fakeJenkins } from "./fake-jenkins.mjs";

console.log((await fakeJenkins()).url);
